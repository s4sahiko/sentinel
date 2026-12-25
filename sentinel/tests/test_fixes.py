"""Regression tests for security, privacy, state-machine, report, and MCP fixes."""
import asyncio
import datetime
import json

import pytest

from sentinel.adapters.mcp.server import SentinelServer
from sentinel.core import approvals, assessment_state as st
from sentinel.core.policy import keys
from sentinel.modules.vibe_guard import config_checks


def call(server, name, **kwargs):
    return asyncio.run(server.call(name, {"schema_version": "2.0", **kwargs}))


def sign(home, assessment_id, data_mode="metadata_only", offset_start_h=0, offset_end_h=1):
    passphrase = "correct horse battery staple"
    fp = keys.setup(home, passphrase) if not (home / "keys").exists() else keys.fingerprint(home)
    key = keys.unlock(home, passphrase)
    now = datetime.datetime.now(datetime.timezone.utc)
    from sentinel.core.orchestrator import Orchestrator
    Orchestrator(home).sign_scope(
        assessment_id, key, {"data_mode": data_mode},
        (now + datetime.timedelta(hours=offset_start_h)).isoformat(),
        (now + datetime.timedelta(hours=offset_end_h)).isoformat(), fp)
    return key, fp


def test_explain_finding_enforces_assessment_data_mode(tmp_path):
    server = SentinelServer(tmp_path / "home")
    aid_local = call(server, "sentinel_initialize_assessment",
                     target={"mode": "repository_audit", "repository_path": "/tmp"})["data"]["assessment_id"]
    sign(tmp_path / "home", aid_local, data_mode="local_only")
    fid_local = server.o.add_finding(aid_local, "vg-eval", "a.js", 10, "potential", ["eval(x)"])
    r = call(server, "sentinel_explain_finding", finding_id=fid_local)
    assert not r["ok"] and r["error"]["code"] == "DATA_POLICY_DENIED"

    aid_src = call(server, "sentinel_initialize_assessment",
                   target={"mode": "repository_audit", "repository_path": "/tmp"})["data"]["assessment_id"]
    sign(tmp_path / "home", aid_src, data_mode="source_assisted")
    fid_src = server.o.add_finding(aid_src, "vg-eval", "a.js", 10, "potential", ["eval(x)"])
    r2 = call(server, "sentinel_explain_finding", finding_id=fid_src)
    assert r2["ok"] and r2["data"]["reproduction"] == ["a.js:10"]


def test_report_with_findings_and_unsupported_format(tmp_path):
    server = SentinelServer(tmp_path / "home")
    aid = call(server, "sentinel_initialize_assessment",
               target={"mode": "repository_audit", "repository_path": "/tmp"})["data"]["assessment_id"]
    sign(tmp_path / "home", aid, data_mode="metadata_only")
    server.o.add_finding(aid, "vg-eval", "a.js", 1, "potential", ["eval(x)"])
    rep = call(server, "sentinel_generate_report", assessment_id=aid, format="json")
    assert rep["ok"], rep
    data = json.loads((tmp_path / "home" / "assessments" / aid / "reports" / "report.json").read_text())
    assert data["coverage"]["configuration"] == "vulnerability identified"

    pdf_rep = call(server, "sentinel_generate_report", assessment_id=aid, format="pdf")
    assert pdf_rep["ok"], pdf_rep
    pdf_bytes = (tmp_path / "home" / "assessments" / aid / "reports" / "report.pdf").read_bytes()
    assert pdf_bytes.startswith(b"%PDF-1.4") and b"%%EOF" in pdf_bytes


def test_status_listing_and_findings_filtering_pagination(tmp_path):
    server = SentinelServer(tmp_path / "home")
    a1 = call(server, "sentinel_initialize_assessment",
              target={"mode": "repository_audit", "repository_path": "/tmp"})["data"]["assessment_id"]
    a2 = call(server, "sentinel_initialize_assessment",
              target={"mode": "repository_audit", "repository_path": "/tmp"})["data"]["assessment_id"]
    sign(tmp_path / "home", a1, data_mode="metadata_only")
    server.o.add_finding(a1, "header-missing", "/", 0, "confirmed", ["h"])
    server.o.add_finding(a1, "vg-eval", "a.js", 1, "potential", ["e"])
    server.o.add_finding(a1, "vg-public-secret", "b.js", 2, "confirmed", ["s"])

    listed = call(server, "sentinel_get_assessment_status", limit=1)
    assert listed["ok"] and len(listed["data"]["assessments"]) == 1 and listed["data"]["next_cursor"] == "1"

    filtered = call(server, "sentinel_get_findings", assessment_id=a1, min_severity="high", limit=1)
    assert filtered["ok"] and filtered["data"]["total"] == 2 and len(filtered["data"]["findings"]) == 1
    assert filtered["data"]["next_cursor"] == "1"


def test_not_before_enforced(tmp_path):
    server = SentinelServer(tmp_path / "home")
    aid = call(server, "sentinel_initialize_assessment",
               target={"mode": "repository_audit", "repository_path": "/tmp"})["data"]["assessment_id"]
    sign(tmp_path / "home", aid, offset_start_h=1, offset_end_h=2)
    r = call(server, "sentinel_audit_repository", assessment_id=aid)
    assert not r["ok"] and r["error"]["code"] == "AUTHORIZATION_REQUIRED"


def test_approvals_consume_enforces_budget_and_hashes(tmp_path):
    server = SentinelServer(tmp_path / "home")
    aid = call(server, "sentinel_initialize_assessment",
               target={"mode": "live", "target_url": "http://127.0.0.1:1/", "environment": "local", "profile": "safe_active"})["data"]["assessment_id"]
    key, fp = sign(tmp_path / "home", aid)
    plan = server.engine.plan(aid)
    record = server.engine.draft_approval(aid, plan[0], fp)
    signed = approvals.sign(tmp_path / "home", key, record)
    approvals.accept(server.o.db, tmp_path / "home", server.o.installation_id, signed)

    scope = server.o.scope(aid)
    sh = keys.digest({k: v for k, v in scope.items() if k not in ("signature", "approver")})
    ph = server.engine.plan_hash(aid)
    with server.o.db.transaction() as c:
        for _ in range(record["max_requests"]):
            approvals.consume(c, aid, "C-config-0", sh, ph)
    with pytest.raises(approvals.ApprovalError) as exc:
        with server.o.db.transaction() as c:
            approvals.consume(c, aid, "C-config-0", sh, ph)
    assert exc.value.code == "APPROVAL_REQUIRED"


def test_finish_run_does_not_crash_when_stopped(tmp_path):
    server = SentinelServer(tmp_path / "home")
    aid = call(server, "sentinel_initialize_assessment",
               target={"mode": "repository_audit", "repository_path": "/tmp"})["data"]["assessment_id"]
    sign(tmp_path / "home", aid)
    st.transition(server.o.db, aid, "running", "agent", "test")
    st.stop(server.o.db, aid, "agent", "user_request")
    server.engine._finish_run(aid, "done")
    assert st.get(server.o.db, aid) == "stopped"


def test_nested_firebase_rtdb_rule_detected(tmp_path):
    (tmp_path / "database.rules.json").write_text(json.dumps({"rules": {"users": {".read": True}}}))
    assert config_checks.scan(tmp_path, ["database.rules.json"]) == [("vg-firebase-open", "database.rules.json", 1)]


def test_site_fingerprinting_and_tailored_planning(tmp_path):
    from sentinel.modules.live.fingerprint import fingerprint_response
    api_prof = fingerprint_response(200, {"content-type": "application/json", "server": "uvicorn"}, '{"openapi": "3.1.0"}')
    assert api_prof["site_type"] == "rest_api"
    assert "FastAPI" in api_prof["frameworks"]
    assert "openapi" in api_prof["api_surfaces"]

    spa_prof = fingerprint_response(200, {"content-type": "text/html", "x-powered-by": "Next.js", "set-cookie": "sid=1"}, '<div id="__NEXT_DATA__"></div>')
    assert spa_prof["site_type"] == "ssr_web_app"
    assert "Next.js" in spa_prof["frameworks"]
    assert "session_cookie" in spa_prof["auth_signals"]

    server = SentinelServer(tmp_path / "home")
    aid = call(server, "sentinel_initialize_assessment",
               target={"mode": "live", "target_url": "http://127.0.0.1:1/", "environment": "local", "profile": "safe_active"})["data"]["assessment_id"]
    sign(tmp_path / "home", aid, data_mode="metadata_only")
    with server.o.db.transaction() as c:
        c.execute("UPDATE assessments SET plan=? WHERE id=?", (json.dumps({"site_profile": api_prof}), aid))
    dry = call(server, "sentinel_run_assessment", assessment_id=aid, dry_run=True)
    assert dry["ok"]
    check_ids = [c["check_id"] for c in dry["data"]["planned_checks"]]
    assert "C-config-0" in check_ids and "C-api-docs" in check_ids

    gql_prof = fingerprint_response(200, {"content-type": "application/json"}, '{"data":{"__schema":{}}}')
    assert gql_prof["site_type"] == "graphql_api"
    with server.o.db.transaction() as c:
        c.execute("UPDATE assessments SET plan=? WHERE id=?", (json.dumps({"site_profile": gql_prof}), aid))
    dry_gql = call(server, "sentinel_run_assessment", assessment_id=aid, dry_run=True)
    assert "C-graphql" in [c["check_id"] for c in dry_gql["data"]["planned_checks"]]


def test_repo_fingerprinting_combined_mode_and_html_report(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "package.json").write_text('{"dependencies":{"next":"15.0.0","jsonwebtoken":"9.0.0","@supabase/supabase-js":"2.0.0"}}')
    (repo / "index.ts").write_text("export const x = 1;\n")
    server = SentinelServer(tmp_path / "home")
    aid = call(server, "sentinel_initialize_assessment", target={
        "mode": "combined", "repository_path": str(repo),
        "target_url": "http://127.0.0.1:1/", "environment": "local", "profile": "safe_active"
    })["data"]["assessment_id"]
    sign(tmp_path / "home", aid, data_mode="metadata_only")
    audit = call(server, "sentinel_audit_repository", assessment_id=aid, checks=["vibe_guard"])
    assert audit["ok"] and audit["data"]["state"] == "ready"
    assert "Next.js" in audit["data"]["repo_profile"]["frameworks"]
    assert "Supabase" in audit["data"]["repo_profile"]["baas"]

    html_rep = call(server, "sentinel_generate_report", assessment_id=aid, format="html")
    assert html_rep["ok"]
    html_text = (tmp_path / "home" / "assessments" / aid / "reports" / "report.html").read_text()
    assert "<!doctype html>" in html_text

    # Combined mode uses repo_profile (Next.js) to plan C-hsts-cache without needing live site_profile yet
    combined_plan = call(server, "sentinel_run_assessment", assessment_id=aid, dry_run=True)
    assert "C-hsts-cache" in [c["check_id"] for c in combined_plan["data"]["planned_checks"]]


def test_passive_retest_live_finding(tmp_path):
    from fixtures_app import App
    app = App(patched=False)
    server = SentinelServer(tmp_path / "home")
    aid = call(server, "sentinel_initialize_assessment", target={
        "mode": "live", "target_url": app.url, "environment": "local", "profile": "safe_active"
    })["data"]["assessment_id"]
    sign(tmp_path / "home", aid, data_mode="metadata_only")
    call(server, "sentinel_discover_application", assessment_id=aid)
    findings = call(server, "sentinel_get_findings", assessment_id=aid)["data"]["findings"]
    header_fid = next(f["finding_id"] for f in findings if f["title"] == "Security header missing")
    ret = call(server, "sentinel_retest_finding", finding_id=header_fid)
    assert ret["ok"] and ret["data"]["still_present"] is True and ret["data"]["verification_result"] == "failed"


def test_defensive_csp_weak_and_auth_gate(tmp_path):
    from sentinel.modules.live import checks as live_checks

    class DummyResp:
        def __init__(self, status, headers, text, url="http://127.0.0.1/"):
            self.status_code = status
            self.headers = headers
            self.text = text
            self.content = text.encode()
            self.url = url

    class DummyHeaders(dict):
        def get_list(self, k):
            return []

    class DummyProxy:
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def request(self, m, p, h=None):
            if p == "/":
                return DummyResp(200, DummyHeaders({"content-security-policy": "script-src 'self' 'unsafe-inline'"}), "<html></html>")
            if p == "/api/me":
                return DummyResp(200, DummyHeaders({"content-type": "application/json"}), '{"user":"alice"}')
            return DummyResp(401, DummyHeaders({"content-type": "application/json"}), "{}")

    found, _ = live_checks.passive_with_profile(DummyProxy())
    assert any(r == "csp-weak" for r, _, _ in found)
    auth_found = live_checks.check_auth_gate(lambda p: DummyProxy(), ["/api/me", "/api/admin"])
    assert auth_found and auth_found[0][0] == "missing-auth"



