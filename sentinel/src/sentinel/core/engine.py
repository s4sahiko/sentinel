"""High-level operations behind the 12 tools. Agent-reachable methods never accept a signature or passphrase."""
import hashlib
import json
import secrets
import shutil
from pathlib import Path

from sentinel.core import approvals, assessment_state as st, audit, journal, jobs as jobmod
from sentinel.core.orchestrator import Orchestrator
from sentinel.core.policy import keys, side_effects
from sentinel.integrations import tools as scanners
from sentinel.modules.live import checks as live_checks
from sentinel.modules.vibe_guard import config_checks

CATEGORY_CHECKS = {
    "configuration": [{"check_id": "C-config-0", "operation": "GET /", "side_effect": "passive_observation", "max_requests": 1}],
}


class ToolError(Exception):
    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code


class Engine:
    def __init__(self, o: Orchestrator, backend: str = "netns"):
        self.o = o
        self.backend = backend

    # ---- status / findings passthroughs are on Orchestrator ----

    def _profiles(self, assessment_id: str) -> tuple[dict, dict]:
        row = self.o.db.conn.execute("SELECT plan FROM assessments WHERE id=?", (assessment_id,)).fetchone()
        if row and row[0]:
            data = json.loads(row[0])
            return data.get("site_profile") or {}, data.get("repo_profile") or {}
        return {}, {}

    def _plan_definitions(self, assessment_id: str, categories: list[str] | None = None) -> list[dict]:
        profile, repo_profile = self._profiles(assessment_id)
        site_type = profile.get("site_type", "unknown")
        api_surfaces = set(profile.get("api_surfaces", []))
        frameworks = set(profile.get("frameworks", [])) | set(repo_profile.get("frameworks", []))
        checks = [{"check_id": "C-config-0", "category": "configuration", "operation": "GET /",
                   "side_effect": "read_only_verification", "max_requests": 3}]
        if site_type in ("spa", "ssr_web_app", "hybrid_web_api", "web_app") or frameworks & {"Next.js", "React", "Angular", "Nuxt", "Vite", "Django", "Flask"}:
            checks.append({"check_id": "C-hsts-cache", "category": "configuration", "operation": "GET /",
                           "side_effect": "passive_observation", "max_requests": 1})
        if site_type in ("rest_api", "graphql_api", "hybrid_web_api") or api_surfaces or frameworks & {"FastAPI", "Express", "Fastify"}:
            checks.append({"check_id": "C-api-docs", "category": "configuration", "operation": "GET /openapi.json",
                           "side_effect": "read_only_verification", "max_requests": 2})
        if site_type == "graphql_api" or "graphql" in api_surfaces:
            checks.append({"check_id": "C-graphql", "category": "configuration", "operation": "GET /graphql",
                           "side_effect": "read_only_verification", "max_requests": 1})
        if profile.get("auth_signals") or api_surfaces:
            checks.append({"check_id": "C-auth-gate", "category": "authentication", "operation": "GET /api/me",
                           "side_effect": "read_only_verification", "max_requests": 3})
        if categories:
            allowed = set(categories)
            checks = [c for c in checks if c["category"] in allowed]
        return checks

    def plan(self, assessment_id: str, categories: list[str] | None = None) -> list[dict]:
        self.o.require_signed(assessment_id)
        plan = self._plan_definitions(assessment_id, categories)
        with self.o.db.transaction() as c:
            for check in plan:
                row = c.execute("SELECT 1 FROM approvals WHERE assessment_id=? AND check_id=?",
                               (assessment_id, check["check_id"])).fetchone()
                if check["side_effect"] == "passive_observation":
                    check["approval_status"] = "not_required"
                else:
                    check["approval_status"] = "approved" if row else "required"
        return plan

    def plan_hash(self, assessment_id: str) -> str:
        self.o.require_signed(assessment_id)
        return keys.digest(self._plan_definitions(assessment_id))

    def draft_approval(self, assessment_id: str, check: dict, approver: str) -> dict:
        scope = self.o.scope(assessment_id)
        scope_hash = keys.digest({k: v for k, v in scope.items() if k not in ("signature", "approver")})
        last = self.o.db.conn.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        method, _, path = check["operation"].partition(" ")
        return approvals.draft(assessment_id, check["check_id"], keys.digest(check), scope["targets"][0]["origin"] if scope["targets"] else "",
                               method, path, "configuration", scope["account_refs"], check["max_requests"], check["side_effect"],
                               scope_hash, self.plan_hash(assessment_id), approver, (last or ["0" * 64])[0], self.o.installation_id)

    def run_live(self, assessment_id: str) -> dict:
        scope = self.o.require_signed(assessment_id)
        if not scope["targets"]:
            raise ToolError("NOT_SUPPORTED", "no live target in scope")
        st.transition(self.o.db, assessment_id, "running", "agent", "run")
        ticket = self.o._ticket(scope, "C-config-0")
        profile: dict = {}
        try:
            from sentinel.core.egress.proxy import JobProxy
            with JobProxy(ticket) as proxy:
                try:
                    found, profile = live_checks.passive_with_profile(proxy)
                except ConnectionError:
                    found, profile = [], {}
                for rule, location, evidence in found:
                    self.o.add_finding(assessment_id, rule, location, 0, "confirmed", [evidence])
                if profile:
                    with self.o.db.transaction() as c:
                        row = c.execute("SELECT plan FROM assessments WHERE id=?", (assessment_id,)).fetchone()
                        existing = json.loads(row[0]) if row and row[0] else {}
                        existing["site_profile"] = profile
                        c.execute("UPDATE assessments SET plan=? WHERE id=?", (json.dumps(existing), assessment_id))
                self._discover_inventory(assessment_id, scope, proxy)
        finally:
            self._finish_run(assessment_id, "discover_done", target_state="ready")
        return profile

    def run_assessment(self, assessment_id: str, *, dry_run: bool = True, categories: list[str] | None = None) -> dict:
        scope = self.o.require_signed(assessment_id)
        planned = self.plan(assessment_id, categories)
        if dry_run:
            return {"planned_checks": planned, "executed": [], "state": st.get(self.o.db, assessment_id)}
        if not scope["targets"]:
            raise ToolError("NOT_SUPPORTED", "no live target in scope")
        st.transition(self.o.db, assessment_id, "running", "agent", "run_assessment")
        executed: list[str] = []
        scope_hash = keys.digest({k: v for k, v in scope.items() if k not in ("signature", "approver")})
        p_hash = self.plan_hash(assessment_id)
        try:
            from sentinel.core.egress.proxy import JobProxy
            ticket = self.o._ticket(scope, "C-config-0")
            for check in planned:
                cid = check["check_id"]
                if cid == "C-hsts-cache":
                    with JobProxy(dict(ticket, check_id=cid)) as proxy:
                        for rule, loc, ev in live_checks.check_hsts_cache(proxy):
                            self.o.add_finding(assessment_id, rule, loc, 0, "confirmed", [ev])
                    executed.append(cid)
                elif check["approval_status"] == "approved":
                    def proxy_for(path, _cid=cid):
                        with self.o.db.transaction() as c:
                            approvals.consume(c, assessment_id, _cid, scope_hash, p_hash)
                        t = dict(ticket, check_id=_cid, operations=[["GET", path]], side_effect="read_only_verification")
                        return JobProxy(t)
                    try:
                        if cid == "C-config-0":
                            for rule, loc, ev in live_checks.active(proxy_for, {"/.env", "/.git/config", "/"}):
                                self.o.add_finding(assessment_id, rule, loc, 0, "confirmed", [ev])
                            executed.append(cid)
                        elif cid == "C-api-docs":
                            for rule, loc, ev in live_checks.check_api_docs(proxy_for):
                                self.o.add_finding(assessment_id, rule, loc, 0, "confirmed", [ev])
                            executed.append(cid)
                        elif cid == "C-graphql":
                            for rule, loc, ev in live_checks.check_graphql(proxy_for):
                                self.o.add_finding(assessment_id, rule, loc, 0, "confirmed", [ev])
                            executed.append(cid)
                        elif cid == "C-auth-gate":
                            row = self.o.db.conn.execute("SELECT plan FROM assessments WHERE id=?", (assessment_id,)).fetchone()
                            routes = [r.split(" ", 1)[1] for r in json.loads(row[0]).get("routes", []) if r.startswith("GET ")] if row and row[0] else []
                            candidates = list(dict.fromkeys(routes + ["/api/me", "/api/admin"]))
                            for rule, loc, ev in live_checks.check_auth_gate(proxy_for, candidates):
                                self.o.add_finding(assessment_id, rule, loc, 0, "confirmed", [ev])
                            executed.append(cid)
                    except approvals.ApprovalError:
                        pass
        finally:
            self._finish_run(assessment_id, "assessment_done", target_state="completed")
        return {"planned_checks": planned, "executed": executed, "state": st.get(self.o.db, assessment_id)}

    def _finish_run(self, assessment_id: str, reason: str, target_state: st.State = "completed") -> None:
        with self.o.db.transaction() as c:
            row = c.execute("SELECT state FROM assessments WHERE id=?", (assessment_id,)).fetchone()
            if row and row[0] == "running":
                st.move(c, assessment_id, target_state, "engine", reason)

    def _discover_inventory(self, assessment_id: str, scope: dict, proxy) -> None:
        """Best-effort sandboxed-browser crawl for the route inventory. Never blocks the assessment:
        a failure here (no sandbox, browser crash, timeout) is swallowed and inventory stays empty.
        Discovered routes are observations only; nothing here is a tested finding."""
        from sentinel.modules.live.discovery import browse
        try:
            result = browse(proxy, scope["targets"][0]["origin"], self.backend, [])
        except Exception:
            return
        with self.o.db.transaction() as c:
            row = c.execute("SELECT plan FROM assessments WHERE id=?", (assessment_id,)).fetchone()
            existing = json.loads(row[0]) if row and row[0] else {}
            existing.update(result)
            c.execute("UPDATE assessments SET plan=? WHERE id=?", (json.dumps(existing), assessment_id))

    def audit_repository(self, assessment_id: str, checks: list[str] | None = None) -> dict:
        scope = self.o.require_signed(assessment_id)
        if not scope["repository_path"]:
            raise ToolError("NOT_SUPPORTED", "no repository in scope")
        selected = set(checks) if checks is not None else {"static", "secrets", "dependencies", "vibe_guard"}
        st.transition(self.o.db, assessment_id, "running", "agent", "audit")
        src = None
        repo_profile: dict = {}
        try:
            from sentinel.modules.live.fingerprint import fingerprint_repo
            src, files, skipped = scanners.stage(Path(scope["repository_path"]))
            repo_profile = fingerprint_repo(src, files)
            with self.o.db.transaction() as c:
                row = c.execute("SELECT plan FROM assessments WHERE id=?", (assessment_id,)).fetchone()
                existing = json.loads(row[0]) if row and row[0] else {}
                existing["repo_profile"] = repo_profile
                c.execute("UPDATE assessments SET plan=? WHERE id=?", (json.dumps(existing), assessment_id))
            findings: list[tuple[str, str, int]] = []
            if "static" in selected:
                try:
                    findings += scanners.opengrep(self.o.home, src, files, self.backend)
                except scanners.ToolError:
                    self.o.add_finding(assessment_id, "scanner-failed", "opengrep", 0, "unable_to_verify", ["static analysis did not complete"])
            if "secrets" in selected:
                try:
                    findings += scanners.betterleaks(self.o.home, src, self.backend)
                except scanners.ToolError:
                    self.o.add_finding(assessment_id, "scanner-failed", "betterleaks", 0, "unable_to_verify", ["secret scan did not complete"])
            if "dependencies" in selected:
                try:
                    findings += scanners.osv(self.o.home, src, self.backend)
                except scanners.ToolError:
                    self.o.add_finding(assessment_id, "scanner-failed", "osv-scanner", 0, "unable_to_verify", ["dependency scan did not complete"])
            if "vibe_guard" in selected:
                findings += config_checks.scan(src, files)
            for rule_id, location, line in findings:
                self.o.add_finding(assessment_id, rule_id, location, line, "potential", [f"{location}:{line}"])
        finally:
            if src is not None:
                shutil.rmtree(src, ignore_errors=True)
            next_state = "ready" if scope["mode"] == "combined" else "completed"
            self._finish_run(assessment_id, "audit_done", target_state=next_state)
        return repo_profile

    def retest(self, finding_id: str) -> dict:
        """Non-interactive passive retest for live configuration findings on a ready assessment."""
        row = self.o.db.conn.execute(
            "SELECT assessment_id, rule_id, location FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
        if not row:
            raise LookupError(finding_id)
        aid, rule_id, location = row
        if rule_id not in ("header-missing", "cookie-flags", "hsts-missing", "cache-control-missing", "server-version-leak"):
            raise ToolError("NOT_SUPPORTED", f"retesting {rule_id} is not supported yet")
        scope = self.o.require_signed(aid)
        if not scope["targets"]:
            raise ToolError("NOT_SUPPORTED", "no live target in scope")
        if st.get(self.o.db, aid) != "ready":
            raise ToolError("INVALID_STATE", "assessment must be in ready state to retest")
        st.transition(self.o.db, aid, "running", "agent", "retest")
        try:
            from sentinel.core.egress.proxy import JobProxy
            with JobProxy(self.o._ticket(scope, "C-retest")) as proxy:
                found, _ = live_checks.passive_with_profile(proxy)
                found += live_checks.check_hsts_cache(proxy)
        finally:
            self._finish_run(aid, "retest_done", target_state="ready")
        still_present = any(r == rule_id and loc == location for r, loc, _ in found)
        return {"finding_id": finding_id, "rule_id": rule_id, "still_present": still_present,
                "verification_result": "failed" if still_present else "passed"}
