"""Ties lifecycle, policy, jobs and findings together. One instance per `~/.sentinel` home."""
import json
import secrets
import shutil
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from sentinel.core import approvals, assessment_state as st, audit, journal, privacy, rules
from sentinel.core.db import Database
from sentinel.core.policy import keys, net, side_effects
from sentinel.core.policy.models import Scope
from sentinel.schemas.tools import InitializeAssessment

CATEGORY_PATHS = {"configuration": ["/", "/.env", "/.git/config"]}


class Orchestrator:
    def __init__(self, home: Path):
        self.home = home
        home.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db = Database(home / "state.db")
        self.jobs: dict[str, object] = {}
        self.installation_id = self._installation_id()
        try:
            self.recovered = journal.recover(self.db)
        except Exception:
            self.recovered = {}

    def _installation_id(self) -> str:
        path = self.home / "installation_id"
        if not path.exists():
            path.write_text(secrets.token_hex(16))
        return path.read_text().strip()

    # -- capabilities -------------------------------------------------
    def capabilities(self) -> dict:
        has_live = bool(shutil.which("mitmdump"))
        return {"engine_version": "0.1.0", "features": [
            {"name": "repository_audit", "status": "implemented", "available": True},
            {"name": "live", "status": "implemented" if has_live else "unavailable", "available": has_live},
            {"name": "combined", "status": "implemented" if has_live else "partial", "available": has_live},
            {"name": "fix_verify", "status": "partial" if has_live else "planned", "available": has_live},
            {"name": "ci_cd", "status": "planned", "available": False},
        ]}

    # -- initialize -----------------------------------------------------
    def initialize(self, target: InitializeAssessment) -> dict:
        t = target.target
        assessment_id = f"A-{secrets.token_hex(4)}"
        resolved = []
        if t.mode in ("live", "combined"):
            try:
                resolved = [net.resolve(t.target_url)]
            except net.OutOfScope as e:
                raise ValueError(str(e)) from e
        draft = {
            "schema_version": "2.0", "assessment_id": assessment_id, "mode": t.mode,
            "repository_path": getattr(t, "repository_path", None),
            "targets": resolved, "environment": getattr(t, "environment", "local"),
            "profile": getattr(t, "profile", "dry_run"),
            "limits": (t.limits.model_dump() if getattr(t, "limits", None) else
                      {"rps": 5, "concurrency": 2, "total_requests": 2000, "timeout_s": 10}),
            "not_before": "", "not_after": "", "excluded_paths": getattr(t, "excluded_paths", None) or [],
            "allow_page_load_gets": False, "data_mode": "local_only", "account_refs": [],
        }
        budget = draft["limits"]["total_requests"]
        with self.db.transaction() as c:
            c.execute("INSERT INTO assessments(id, state, budget) VALUES(?, 'awaiting_authorization', ?)", (assessment_id, budget))
            audit.append(c, "created", assessment=assessment_id)
            c.execute("UPDATE assessments SET scope=? WHERE id=?", (json.dumps(draft), assessment_id))
            audit.append(c, "draft_created", assessment=assessment_id)
        (self.home / "assessments" / assessment_id).mkdir(parents=True, exist_ok=True, mode=0o700)
        return {"assessment_id": assessment_id, "state": "awaiting_authorization",
                "approval": {"command": f"sentinel approve {assessment_id}", "reason_code": "scope_signature"}}

    # -- scope signing (invoked by the CLI, never by an agent) ----------
    def sign_scope(self, assessment_id: str, key, overrides: dict, not_before: str, not_after: str, fingerprint: str) -> None:
        with self.db.transaction() as c:
            row = c.execute("SELECT scope, state FROM assessments WHERE id=?", (assessment_id,)).fetchone()
            if not row or row[1] != "awaiting_authorization":
                raise st.InvalidState("no draft to sign")
            scope = {**json.loads(row[0]), **overrides, "not_before": not_before, "not_after": not_after}
            model = Scope.model_validate(scope)  # raises on an incomplete or malformed scope
            scope["signature"] = keys.sign(key, "sentinel.scope.v2", model.model_dump())
            scope["approver"] = fingerprint
            c.execute("UPDATE assessments SET scope=?, data_mode=? WHERE id=?", (json.dumps(scope), scope["data_mode"], assessment_id))
            assessment_state_move(c, assessment_id, "ready", "operator", "scope_signed")
            audit.append(c, "scope_signed", assessment=assessment_id, scope_hash=keys.digest(model.model_dump()))

    def scope(self, assessment_id: str) -> dict:
        row = self.db.conn.execute("SELECT scope FROM assessments WHERE id=?", (assessment_id,)).fetchone()
        if not row or not row[0]:
            raise LookupError(assessment_id)
        return json.loads(row[0])

    def require_signed(self, assessment_id: str) -> dict:
        scope = self.scope(assessment_id)
        if "signature" not in scope:
            raise PermissionError("AUTHORIZATION_REQUIRED")
        model = Scope.model_validate({k: v for k, v in scope.items() if k not in ("signature", "approver")})
        if not keys.verify(self.home, "sentinel.scope.v2", model.model_dump(), scope["signature"]):
            raise PermissionError("AUTHORIZATION_REQUIRED")
        now = datetime.now(timezone.utc)
        if scope.get("not_before") and now < _parse_iso(scope["not_before"]):
            raise PermissionError("AUTHORIZATION_REQUIRED")
        if scope.get("not_after") and now > _parse_iso(scope["not_after"]):
            raise PermissionError("AUTHORIZATION_EXPIRED")
        return scope

    # -- running a live job ---------------------------------------------
    def _ticket(self, scope: dict, check_id: str, *, operations=(), side_effect="passive_observation",
               body_sha256=None) -> dict:
        target = scope["targets"][0]
        return {"db": str(self.home / "state.db"), "assessment_id": scope["assessment_id"], "check_id": check_id,
                "origin": target["origin"], "ip": target["addresses"][0], "excluded": scope["excluded_paths"],
                "operations": list(operations), "allow_passive": True, "page_load_gets": scope["allow_page_load_gets"],
                "environment": scope["environment"], "side_effect": side_effect, "body_sha256": body_sha256,
                "max_requests": scope["limits"]["total_requests"] - journal.used(self.db, scope["assessment_id"]),
                "rps": scope["limits"]["rps"], "concurrency": scope["limits"]["concurrency"],
                "timeout_s": scope["limits"]["timeout_s"]}

    def add_finding(self, assessment_id: str, rule_id: str, location: str | None, line: int, status: str,
                    evidence: list[str]) -> str:
        finding_id = f"F-{secrets.token_hex(4)}"
        with self.db.transaction() as c:
            c.execute("INSERT INTO findings VALUES(?,?,?,?,?,?,?)", (finding_id, assessment_id, rule_id, location, line,
                      status, json.dumps([privacy.redact(e) for e in evidence])))
            audit.append(c, "finding", finding_id=finding_id, assessment=assessment_id, rule=rule_id, status=status)
        return finding_id

    def findings(self, assessment_id: str) -> list[dict]:
        rows = self.db.conn.execute("SELECT finding_id, rule_id, location, status FROM findings WHERE assessment_id=?",
                                    (assessment_id,)).fetchall()
        out = []
        for finding_id, rule_id, location, status in rows:
            title, severity, *_ = rules.RULES.get(rule_id, (rule_id, "info"))
            out.append({"finding_id": finding_id, "title": title, "severity": severity, "status": status, "location": location})
        return out

    def explain(self, finding_id: str) -> dict:
        row = self.db.conn.execute("SELECT assessment_id, rule_id, location, line, status, evidence FROM findings WHERE finding_id=?",
                                   (finding_id,)).fetchone()
        if not row:
            raise LookupError(finding_id)
        _, rule_id, location, line, status, evidence = row
        title, severity, cwe, owasp, impact, remediation = rules.RULES.get(rule_id, (rule_id, "info", "", "", "", ""))
        return {"finding": {"finding_id": finding_id, "title": title, "severity": severity, "status": status, "location": location},
                "summary": title, "impact": impact, "remediation": remediation, "confidence": "high" if status == "confirmed" else "medium",
                "cwe": cwe, "owasp": [owasp] if owasp else [], "cvss": None, "references": [],
                "reproduction": [f"{location}:{line}"] if location else None,
                "untrusted": {"evidence_excerpts": json.loads(evidence)}}

    def finding_assessment(self, finding_id: str) -> str:
        row = self.db.conn.execute("SELECT assessment_id FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
        if not row:
            raise LookupError(finding_id)
        return row[0]

    def status(self, assessment_id: str | None, cursor: str | None = None, limit: int = 25) -> dict:
        if assessment_id is None:
            offset = int(cursor) if cursor and cursor.isdigit() else 0
            rows = self.db.conn.execute(
                "SELECT id, state, data_mode, budget FROM assessments ORDER BY rowid DESC LIMIT ? OFFSET ?",
                (limit + 1, offset)).fetchall()
            has_more = len(rows) > limit
            items = [{"assessment_id": r[0], "state": r[1], "data_mode": r[2],
                      "requests_used": journal.used(self.db, r[0]), "request_budget": r[3]} for r in rows[:limit]]
            return {"assessments": items, "next_cursor": str(offset + limit) if has_more else None}
        row = self.db.conn.execute("SELECT state, data_mode, plan, budget FROM assessments WHERE id=?", (assessment_id,)).fetchone()
        if not row:
            raise LookupError(assessment_id)
        counts = dict.fromkeys(["done", "running", "pending", "failed", "skipped", "indeterminate"], 0)
        for (s,) in self.db.conn.execute("SELECT status FROM findings WHERE assessment_id=?", (assessment_id,)):
            counts["done"] += 1
        inventory = None
        site_profile = None
        repo_profile = None
        if row[2]:
            plan_data = json.loads(row[2])
            if row[1] == "source_assisted":
                inventory = sorted(plan_data.get("routes", []) + plan_data.get("forms", [])) or None
            if row[1] in ("metadata_only", "source_assisted"):
                site_profile = plan_data.get("site_profile")
                repo_profile = plan_data.get("repo_profile")
        return {"assessment_id": assessment_id, "kind": "assessment", "parent_id": None, "state": row[0], "phase": "none",
                "data_mode": row[1], "checks": counts, "requests_used": journal.used(self.db, assessment_id),
                "request_budget": row[3], "reason_code": None, "site_profile": site_profile,
                "repo_profile": repo_profile, "inventory": inventory, "verification_result": None}


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def assessment_state_move(c, assessment_id, to, actor, reason):
    from sentinel.core.assessment_state import move
    move(c, assessment_id, to, actor, reason)
