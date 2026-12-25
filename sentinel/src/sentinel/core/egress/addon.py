"""mitmproxy addon: one proxy per job, one ticket. Every request is rechecked on the wire."""
import asyncio
import hashlib
import json
import os
import time
from urllib.parse import urlsplit

from mitmproxy import http

from sentinel.core import assessment_state, journal
from sentinel.core.db import Database
from sentinel.core.policy import net, side_effects

T = json.loads(open(os.environ["SENTINEL_TICKET"]).read())
SCHEME, HOST, PORT = net.origin_of(T["origin"])
OVERRIDES = ("x-http-method-override", "x-method-override", "x-http-method")


class Enforce:
    def __init__(self):
        self.db = Database(T["db"])
        self.count = 0
        self.next_at = 0.0
        self.slots = asyncio.Semaphore(T["concurrency"])
        self.statuses: list[int] = []

    def _record(self, flow, verdict: str):
        with open(T["decisions"], "a") as f:
            f.write(json.dumps({"verdict": verdict, "method": flow.request.method, "origin": f"{flow.request.host}:{flow.request.port}",
                                "path": flow.request.path.split("?")[0][:200]}) + "\n")

    def _deny(self, flow, why: str):
        self._record(flow, why)
        flow.response = http.Response.make(403, why.encode(), {"x-sentinel-denied": why})

    def http_connect(self, flow):
        if (flow.request.host.rstrip("."), flow.request.port) != (HOST, PORT):
            self._deny(flow, "SCOPE_VIOLATION")

    async def request(self, flow):
        r = flow.request
        flow.metadata.pop("seq", None)
        if (r.scheme, r.host.rstrip("."), r.port) != (SCHEME, HOST, PORT):
            return self._deny(flow, "SCOPE_VIOLATION")
        expected = {f"{HOST}:{PORT}"} | ({HOST} if PORT == (443 if SCHEME == "https" else 80) else set())
        if (r.host_header or "").lower() not in expected or (r.scheme == "https" and flow.client_conn.sni not in (HOST, None if ":" in HOST else HOST)):
            return self._deny(flow, "SCOPE_VIOLATION")
        if (SCHEME == "https" and r.authority not in ("", *expected)) or not net.path_is_canonical(r.path):
            return self._deny(flow, "SCOPE_VIOLATION")
        if "upgrade" in r.headers or any(h in r.headers for h in OVERRIDES) or "_method=" in r.path:
            return self._deny(flow, "SIDE_EFFECT_BLOCKED")
        if net.excluded(r.path, T["excluded"]):
            return self._deny(flow, "SCOPE_VIOLATION")
        body = r.get_content(strict=False) or b""
        op = [r.method, r.path]
        if op in T["operations"]:
            if T.get("body_sha256") and hashlib.sha256(body).hexdigest() != T["body_sha256"]:
                return self._deny(flow, "APPROVAL_INVALID")
            level = T["side_effect"]
        elif T["allow_passive"] and r.method in ("GET", "HEAD"):
            navigation = r.headers.get("sec-fetch-dest", "") == "document"
            level = side_effects.classify(r.method, r.path, navigation=navigation, page_load_gets=T["page_load_gets"])
            if level != "passive_observation" or (T["environment"] == "production" and r.path != "/"
                                                  and not side_effects.STATIC.search(r.path.split("?")[0])):
                return self._deny(flow, "SIDE_EFFECT_BLOCKED")
        else:
            return self._deny(flow, "SIDE_EFFECT_BLOCKED")
        if self.count >= T["max_requests"]:
            return self._deny(flow, "BUDGET_EXHAUSTED")
        self.count += 1
        await self.slots.acquire()
        flow.metadata["slot"] = True
        delay = self.next_at - time.monotonic()
        self.next_at = max(self.next_at, time.monotonic()) + 1 / T["rps"]
        if delay > 0:
            await asyncio.sleep(delay)
        try:  # state and budget are checked atomically with the durable intent, after any waiting
            flow.metadata["seq"] = journal.intend(self.db, T["assessment_id"], T["check_id"], level)
        except journal.Refused as e:
            self._release(flow)
            return self._deny(flow, e.code)
        self._record(flow, "sent")

    def server_connect(self, data):
        host, port = data.server.address[:2]
        if (host.rstrip("."), port) != (HOST, PORT):
            data.server.error = "out of scope"
            return
        if SCHEME == "https":
            data.server.sni = HOST
        data.server.address = (T["ip"], PORT)

    def _release(self, flow):
        if flow.metadata.pop("slot", False):
            self.slots.release()

    def _finish(self, flow, outcome: str):
        self._release(flow)
        if seq := flow.metadata.pop("seq", None):
            journal.complete(self.db, seq, outcome)

    def response(self, flow):
        if "seq" not in flow.metadata:
            return
        self.statuses = (self.statuses + [flow.response.status_code])[-50:]
        self._finish(flow, "response")
        if len(self.statuses) >= 10 and sum(s >= 500 for s in self.statuses) / len(self.statuses) >= 0.2:
            try:
                assessment_state.transition(self.db, T["assessment_id"], "paused", "engine", "circuit_breaker")
            except assessment_state.InvalidState:
                pass

    def error(self, flow):
        self._finish(flow, "error")


addons = [Enforce()]
