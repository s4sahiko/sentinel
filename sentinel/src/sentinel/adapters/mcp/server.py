"""MCP server: translates tool calls to engine calls. Contains no security logic of its own."""
import asyncio
import json
import sys
from pathlib import Path

from pydantic import ValidationError

from sentinel.core.engine import Engine, ToolError
from sentinel.core.orchestrator import Orchestrator
from sentinel.core import approvals as approvals_mod, assessment_state as st
from sentinel.core.privacy_filter import denied, filtered
from sentinel.core import report as report_mod
from sentinel.schemas.tools import TOOL_INPUTS

CATEGORY = {"INVALID_INPUT": "invalid_request", "NOT_FOUND": "invalid_request", "NOT_SUPPORTED": "invalid_request",
            "INVALID_STATE": "invalid_request", "INCOMPLETE_SCOPE": "invalid_request",
            "AUTHORIZATION_REQUIRED": "unauthorized", "AUTHORIZATION_EXPIRED": "unauthorized", "DATA_POLICY_DENIED": "unauthorized",
            "SCOPE_VIOLATION": "out_of_scope", "SIDE_EFFECT_BLOCKED": "out_of_scope",
            "APPROVAL_REQUIRED": "approval", "APPROVAL_INVALID": "approval",
            "TOOL_UNAVAILABLE": "scanner", "TOOL_INTEGRITY_FAILED": "scanner", "SCANNER_FAILED": "scanner", "TARGET_UNREACHABLE": "scanner",
            "BUDGET_EXHAUSTED": "limit", "STOPPED": "limit", "INTERNAL": "internal"}


def err(code: str, message: str) -> dict:
    return {"ok": False, "schema_version": "2.0", "error": {"category": CATEGORY.get(code, "internal"), "code": code,
            "message": message, "retryable": code in ("SCANNER_FAILED", "TARGET_UNREACHABLE")}}


def ok(data: dict) -> dict:
    return {"ok": True, "schema_version": "2.0", "data": data}


class SentinelServer:
    def __init__(self, home: Path):
        self.o = Orchestrator(home)
        self.engine = Engine(self.o)

    def data_mode(self, assessment_id: str) -> str:
        try:
            return self.o.scope(assessment_id).get("data_mode", "local_only")
        except LookupError:
            return "local_only"

    async def call(self, name: str, arguments: dict) -> dict:
        model = TOOL_INPUTS.get(name)
        if model is None:
            return err("NOT_SUPPORTED", f"unknown tool {name}")
        try:
            parsed = model.model_validate(arguments)
        except ValidationError as e:
            return err("INVALID_INPUT", str(e)[:500])
        try:
            result = await asyncio.to_thread(self._dispatch, name, parsed)
        except LookupError:
            return err("NOT_FOUND", "unknown id")
        except PermissionError as e:
            return err(str(e), "authorization required or expired")
        except (st.InvalidState, approvals_mod.ApprovalError, ToolError) as e:
            return err(getattr(e, "code", "INTERNAL"), str(e))
        except Exception as e:  # noqa: BLE001 - never leak internals to an agent
            return err("INTERNAL", "an unexpected error occurred")
        assessment_id = getattr(parsed, "assessment_id", None)
        if assessment_id is None and getattr(parsed, "finding_id", None):
            try:
                assessment_id = self.o.finding_assessment(parsed.finding_id)
            except LookupError:
                assessment_id = None
        mode = self.data_mode(assessment_id) if assessment_id else "local_only"
        if denied(name, mode):
            return err("DATA_POLICY_DENIED", "this assessment's data mode does not permit returning findings")
        return ok(filtered(name, mode, result))

    def _dispatch(self, name: str, parsed) -> dict:
        if name == "sentinel_get_capabilities":
            return self.o.capabilities()
        if name == "sentinel_initialize_assessment":
            return self.o.initialize(parsed)
        if name == "sentinel_audit_repository":
            repo_profile = self.engine.audit_repository(parsed.assessment_id, checks=parsed.checks)
            return {"job_id": None, "assessment_id": parsed.assessment_id, "state": st.get(self.o.db, parsed.assessment_id),
                    "repo_profile": repo_profile}
        if name == "sentinel_discover_application":
            profile = self.engine.run_live(parsed.assessment_id)
            return {"job_id": None, "assessment_id": parsed.assessment_id, "state": st.get(self.o.db, parsed.assessment_id),
                    "site_profile": profile}
        if name == "sentinel_run_assessment":
            run_out = self.engine.run_assessment(parsed.assessment_id, dry_run=parsed.dry_run, categories=parsed.categories)
            plan = run_out["planned_checks"]
            return {"job_id": None, "assessment_id": parsed.assessment_id, "state": run_out["state"],
                    "executed_checks": run_out["executed"],
                    "planned_checks": [{"check_id": c["check_id"], "category": c["category"], "operation": c["operation"],
                                        "side_effect": c["side_effect"], "max_requests": c["max_requests"], "approval_status": c["approval_status"]} for c in plan],
                    "approval": {"command": f"sentinel approve {parsed.assessment_id}", "reason_code": "check_approval"}
                              if any(c["approval_status"] == "required" for c in plan) else None}
        if name == "sentinel_get_assessment_status":
            return self.o.status(parsed.assessment_id, cursor=parsed.cursor, limit=parsed.limit)
        if name == "sentinel_get_findings":
            items = self.o.findings(parsed.assessment_id)
            if parsed.status is not None:
                items = [f for f in items if f["status"] in parsed.status]
            if parsed.min_severity is not None:
                rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
                min_rank = rank[parsed.min_severity]
                items = [f for f in items if rank.get(f["severity"], 0) >= min_rank]
            total = len(items)
            offset = int(parsed.cursor) if parsed.cursor and parsed.cursor.isdigit() else 0
            page = items[offset:offset + parsed.limit]
            next_cursor = str(offset + parsed.limit) if offset + parsed.limit < total else None
            return {"findings": page, "next_cursor": next_cursor, "total": total}
        if name in ("sentinel_validate_finding", "sentinel_retest_finding"):
            return self.engine.retest(parsed.finding_id)
        if name == "sentinel_generate_report":
            if parsed.format not in ("markdown", "json", "html", "pdf"):
                raise ToolError("NOT_SUPPORTED", f"report format {parsed.format} is not supported")
            return report_mod.generate(self.o, parsed.assessment_id, parsed.format)
        if name == "sentinel_stop_assessment":
            if parsed.target.kind == "all":
                ids = [r[0] for r in self.o.db.conn.execute(
                    "SELECT id FROM assessments WHERE state NOT IN ('completed','failed','stopped','cancelled')")]
            else:
                ids = [parsed.target.assessment_id]
            results = []
            for aid in ids:
                before, after = st.stop(self.o.db, aid, "agent", parsed.reason_code)
                results.append({"assessment_id": aid, "previous_state": before, "state": after})
            return {"results": results}
        if name == "sentinel_explain_finding":
            return self.o.explain(parsed.finding_id)
        raise ToolError("NOT_SUPPORTED")


async def serve_stdio(home: Path | None = None) -> None:
    """Minimal JSON-RPC 2.0 MCP stdio server exposing the 12 SENTINEL tools."""
    server = SentinelServer(home or (Path.home() / ".sentinel"))
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}
        if method == "initialize":
            res = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                   "serverInfo": {"name": "sentinel", "version": "0.1.0"}}
        elif method == "notifications/initialized":
            continue
        elif method == "ping":
            res = {}
        elif method == "tools/list":
            res = {"tools": [{"name": n, "inputSchema": m.model_json_schema()} for n, m in TOOL_INPUTS.items()]}
        elif method == "tools/call":
            out = await server.call(params.get("name", ""), params.get("arguments") or {})
            res = {"content": [{"type": "text", "text": json.dumps(out)}], "isError": not out.get("ok", False)}
        elif req_id is None:
            continue
        else:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id,
                                         "error": {"code": -32601, "message": f"Method not found: {method}"}}) + "\n")
            sys.stdout.flush()
            continue
        if req_id is not None:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": res}) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    asyncio.run(serve_stdio())
