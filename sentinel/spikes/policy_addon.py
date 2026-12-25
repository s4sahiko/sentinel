"""M0 spike (throwaway): decide before connecting, pin the address, keep SNI and verification."""
import os
from mitmproxy import http

HOST, IP, PORT = "app.test", "127.0.0.1", int(os.environ["APP_PORT"])
BADCERT_HOST, BADCERT_PORT = "badcert.test", int(os.environ["BAD_PORT"])
ALLOWED = {(HOST, PORT): IP, (BADCERT_HOST, BADCERT_PORT): IP}

def deny(flow, why):
    flow.response = http.Response.make(403, why.encode(), {"x-denied": why})

def http_connect(flow):
    if (flow.request.host, flow.request.port) not in ALLOWED:
        deny(flow, "connect-out-of-scope")

def requestheaders(flow):
    r = flow.request
    key = (r.host, r.port)
    if key not in ALLOWED: return deny(flow, "origin")
    if r.scheme != "https": return deny(flow, "scheme")
    if r.host_header != f"{r.host}:{r.port}": return deny(flow, "host-header")
    if flow.client_conn.sni != r.host: return deny(flow, "sni")
    if r.authority or not r.path.startswith("/"): return deny(flow, "request-target")
    if "upgrade" in r.headers: return deny(flow, "upgrade")
    if r.method not in ("GET", "HEAD"): return deny(flow, "method")
    if r.path.startswith("/blocked"): return deny(flow, "path")

def server_connect(data):
    ip = ALLOWED.get(tuple(data.server.address))
    if ip is None:
        data.server.error = "out of scope"
        return
    data.server.sni = data.server.address[0]
    data.server.address = (ip, data.server.address[1])
