"""A deliberately vulnerable app and its patched twin, for local tests only."""
import http.server
import json
import threading

USERS = {"alice": ("alice-pass", "tok-alice"), "bob": ("bob-pass", "tok-bob")}
ORDERS = {"101": ("alice", "ALICE-SYNTH-1"), "202": ("bob", "BOB-SYNTH-2")}


class App(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, patched: bool):
        self.patched, self.seen = patched, []
        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server_port}"


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, status, body, ctype="application/json", extra=()):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if self.server.patched:
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.server.seen.append(("GET", self.path))
        user = next((u for u, (_, t) in USERS.items() if self.headers.get("Authorization") == f"Bearer {t}"), None)
        if self.path == "/":
            cookie = "sid=abc; HttpOnly; SameSite=Lax" if self.server.patched else "sid=abc"
            page = '<a href="/about">about</a><a href="/account/delete">x</a><form action="/api/login" method="post"><input name="username"></form><script>fetch("/api/me")</script>'
            return self.send(200, page, "text/html", [("Set-Cookie", cookie)])
        if self.path == "/about":
            return self.send(200, "<p>about</p>", "text/html")
        if self.path == "/.env" and not self.server.patched:
            return self.send(200, "DATABASE_PASSWORD=hunter2-synthetic\n", "text/plain")
        if self.path.startswith("/api/orders/"):
            order = ORDERS.get(self.path.rsplit("/", 1)[1])
            if not user:
                return self.send(401, "{}")
            if not order or (self.server.patched and order[0] != user):
                return self.send(404, "{}")
            return self.send(200, json.dumps({"owner": order[0], "note": order[1]}))
        self.send(404, "not found", "text/plain")

    def do_POST(self):
        self.server.seen.append(("POST", self.path))
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        entry = USERS.get(body.get("username"))
        if self.path == "/api/login" and entry and entry[0] == body.get("password"):
            return self.send(200, json.dumps({"token": entry[1]}))
        self.send(401, "{}")
