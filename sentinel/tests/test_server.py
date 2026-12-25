"""End-to-end: initialize -> sign -> audit/discover -> findings -> report, through the MCP dispatch layer."""
import asyncio
import datetime
import json
import shutil

import pytest

from fixtures_app import App
from sentinel.adapters.mcp.server import SentinelServer
from sentinel.core.policy import keys

def _playwright_installed():
    try:
        import playwright.sync_api  # noqa: F401
        return True
    except ImportError:
        return False


def _netns_available():
    from sentinel.core import sandbox
    try:
        sandbox.prefix("netns")
        return True
    except sandbox.Unavailable:
        return False


requires_sandbox = pytest.mark.skipif(
    not shutil.which("mitmdump") or not _netns_available() or not _playwright_installed(),
    reason="needs mitmproxy, working netns (unshare), and playwright")


def call(server, name, **kwargs):
    return asyncio.run(server.call(name, {"schema_version": "2.0", **kwargs}))


def sign(home, assessment_id, data_mode="metadata_only"):
    passphrase = "correct horse battery staple"
    fp = keys.setup(home, passphrase) if not (home / "keys").exists() else keys.fingerprint(home)
    key = keys.unlock(home, passphrase)
    from sentinel.core.orchestrator import Orchestrator
    Orchestrator(home).sign_scope(assessment_id, key, {"data_mode": data_mode}, datetime.datetime.now(datetime.timezone.utc).isoformat(),
                                  (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)).isoformat(), fp)


def test_repository_audit_finds_seeded_issues_and_nothing_on_a_clean_twin(tmp_path, install_tools):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.js").write_text('function f(x){ eval(x) }\n')
    (repo / "src" / "k.js").write_text(f'const token = "ghp_{"".join(chr(97+((i*7+3)%26)) for i in range(36))}";\n')
    server = SentinelServer(tmp_path / "home")
    install_tools(tmp_path / "home")
    r = call(server, "sentinel_initialize_assessment", target={"mode": "repository_audit", "repository_path": str(repo)})
    assert r["ok"], r
    aid = r["data"]["assessment_id"]
    sign(tmp_path / "home", aid)
    r = call(server, "sentinel_audit_repository", assessment_id=aid)
    assert r["ok"] and r["data"]["state"] == "completed"
    findings = call(server, "sentinel_get_findings", assessment_id=aid)["data"]["findings"]
    rules_found = {f["title"] for f in findings}
    assert any("evaluation" in t or "Dynamic" in t for t in rules_found)
    assert any("Secret" in t for t in rules_found)

    clean = tmp_path / "clean"; clean.mkdir()
    (clean / "ok.js").write_text("export const add = (a, b) => a + b;\n")
    r2 = call(server, "sentinel_initialize_assessment", target={"mode": "repository_audit", "repository_path": str(clean)})
    aid2 = r2["data"]["assessment_id"]
    sign(tmp_path / "home", aid2)
    call(server, "sentinel_audit_repository", assessment_id=aid2)
    findings2 = call(server, "sentinel_get_findings", assessment_id=aid2)["data"]["findings"]
    real = [f for f in findings2 if f["status"] != "unable_to_verify"]
    assert real == []


def test_data_mode_blocks_findings_until_opted_in(tmp_path, install_tools):
    repo = tmp_path / "repo"; repo.mkdir()
    (repo / "x.js").write_text("eval(x)\n")
    server = SentinelServer(tmp_path / "home")
    install_tools(tmp_path / "home")
    aid = call(server, "sentinel_initialize_assessment", target={"mode": "repository_audit", "repository_path": str(repo)})["data"]["assessment_id"]
    sign(tmp_path / "home", aid, data_mode="local_only")
    call(server, "sentinel_audit_repository", assessment_id=aid)
    r = call(server, "sentinel_get_findings", assessment_id=aid)
    assert not r["ok"] and r["error"]["code"] == "DATA_POLICY_DENIED"
    status = call(server, "sentinel_get_assessment_status", assessment_id=aid)
    assert status["ok"] and status["data"]["checks"]["done"] >= 1


def test_live_discovery_requires_authorization_first(tmp_path):
    server = SentinelServer(tmp_path / "home")
    r = call(server, "sentinel_initialize_assessment",
             target={"mode": "live", "target_url": "http://127.0.0.1:1/", "environment": "local", "profile": "passive_only"})
    aid = r["data"]["assessment_id"]
    denied = call(server, "sentinel_discover_application", assessment_id=aid)
    assert not denied["ok"] and denied["error"]["code"] == "AUTHORIZATION_REQUIRED"


@requires_sandbox
def test_live_discovery_against_a_vulnerable_fixture_through_the_proxy(tmp_path):
    app = App(patched=False)
    server = SentinelServer(tmp_path / "home")
    r = call(server, "sentinel_initialize_assessment",
             target={"mode": "live", "target_url": app.url, "environment": "local", "profile": "safe_active"})
    aid = r["data"]["assessment_id"]
    sign(tmp_path / "home", aid)
    result = call(server, "sentinel_discover_application", assessment_id=aid)
    assert result["ok"], result
    findings = call(server, "sentinel_get_findings", assessment_id=aid)["data"]["findings"]
    assert any(f["title"] == "Security header missing" for f in findings)


@requires_sandbox
def test_crawled_inventory_is_gated_by_data_mode(tmp_path):
    app = App(patched=False)
    server = SentinelServer(tmp_path / "home")
    aid = call(server, "sentinel_initialize_assessment",
              target={"mode": "live", "target_url": app.url, "environment": "local", "profile": "safe_active"})["data"]["assessment_id"]
    sign(tmp_path / "home", aid, data_mode="source_assisted")
    call(server, "sentinel_discover_application", assessment_id=aid)
    status = call(server, "sentinel_get_assessment_status", assessment_id=aid)["data"]
    assert status["inventory"] and "GET /about" in status["inventory"]

    aid2 = call(server, "sentinel_initialize_assessment",
               target={"mode": "live", "target_url": app.url, "environment": "local", "profile": "safe_active"})["data"]["assessment_id"]
    sign(tmp_path / "home", aid2, data_mode="metadata_only")
    call(server, "sentinel_discover_application", assessment_id=aid2)
    status2 = call(server, "sentinel_get_assessment_status", assessment_id=aid2)["data"]
    assert status2.get("inventory") is None


def test_stop_all_is_idempotent_and_final(tmp_path):
    server = SentinelServer(tmp_path / "home")
    aid = call(server, "sentinel_initialize_assessment", target={"mode": "repository_audit", "repository_path": "/tmp"})["data"]["assessment_id"]
    r1 = call(server, "sentinel_stop_assessment", target={"kind": "assessment", "assessment_id": aid}, reason_code="user_request")
    r2 = call(server, "sentinel_stop_assessment", target={"kind": "assessment", "assessment_id": aid}, reason_code="user_request")
    assert r1["data"]["results"][0]["state"] == "stopped" == r2["data"]["results"][0]["state"]


def test_malformed_input_never_reaches_the_engine(tmp_path):
    server = SentinelServer(tmp_path / "home")
    r = call(server, "sentinel_initialize_assessment", target={"mode": "live", "target_url": "http://a@evil/", "environment": "local", "profile": "passive_only"})
    assert not r["ok"] and r["error"]["code"] == "INVALID_INPUT"


def test_internal_errors_are_not_leaked(tmp_path, monkeypatch):
    server = SentinelServer(tmp_path / "home")

    def boom(*a, **k):
        raise RuntimeError("super secret traceback detail")

    monkeypatch.setattr(server.o, "capabilities", boom)
    r = call(server, "sentinel_get_capabilities")
    assert not r["ok"] and r["error"]["code"] == "INTERNAL" and "secret" not in json.dumps(r)
