import shutil

import pytest

from fixtures_app import App
from sentinel.core import assessment_state as st, journal
from sentinel.core.db import Database
from sentinel.core.egress.proxy import JobProxy

pytestmark = pytest.mark.skipif(not shutil.which("mitmdump"), reason="mitmproxy not installed")


def ticket(tmp_path, app, **extra):
    db = Database(tmp_path / "s.db")
    st.create(db, "A-egress", 100)
    st.transition(db, "A-egress", "ready", "operator", "t")
    st.transition(db, "A-egress", "running", "agent", "t")
    base = {"db": str(tmp_path / "s.db"), "assessment_id": "A-egress", "check_id": "C-1", "origin": app.url, "ip": "127.0.0.1",
            "excluded": ["/logout"], "operations": [], "allow_passive": True, "page_load_gets": False, "environment": "local",
            "side_effect": "passive_observation", "max_requests": 20, "rps": 20, "concurrency": 2}
    return db, {**base, **extra}


def test_proxy_enforces_the_ticket(tmp_path):
    app, other = App(True), App(True)
    db, t = ticket(tmp_path, app)
    with JobProxy(t) as proxy:
        assert proxy.request("GET", "/").status_code == 200
        for method, path in [("POST", "/api/login"), ("GET", "/api/orders/101"), ("GET", "/logout"),
                             ("GET", "/x.js?_method=DELETE"), ("DELETE", "/")]:
            assert proxy.request(method, path).status_code == 403, (method, path)
        assert proxy.request("GET", "/", {"Host": "evil.test"}).status_code == 403
        assert proxy.request("GET", "/", {"X-HTTP-Method-Override": "DELETE"}).status_code == 403
        proxy.ticket = {**t, "origin": other.url}
        assert proxy.request("GET", "/").status_code == 403
    assert app.seen == [("GET", "/")] and other.seen == []
    assert journal.used(db, "A-egress") == 1


def test_stop_and_budget_apply_on_the_wire(tmp_path):
    app = App(True)
    db, t = ticket(tmp_path, app, max_requests=2)
    with JobProxy(t) as proxy:
        assert proxy.request("GET", "/").status_code == 200
        st.stop(db, "A-egress", "agent", "user_request")
        assert proxy.request("GET", "/").headers["x-sentinel-denied"] == "STOPPED"
        assert proxy.request("GET", "/").headers["x-sentinel-denied"] == "BUDGET_EXHAUSTED"
    assert len(app.seen) == 1


def test_proxy_requires_its_job_credential(tmp_path):
    app = App(True)
    _, t = ticket(tmp_path, app)
    with JobProxy(t) as proxy:
        proxy.auth = ("job", "wrong")
        assert proxy.request("GET", "/").status_code == 407
    assert app.seen == []
