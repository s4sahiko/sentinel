"""Runs inside the no-network sandbox and tries to reach things it should and should not."""
import base64, hashlib, json, os, socket, ssl
from cryptography import x509
from cryptography.hazmat.primitives import serialization

APP, BAD = int(os.environ["APP_PORT"]), int(os.environ["BAD_PORT"])
CANARY, PLAIN, HOSTPROXY = (int(os.environ[k]) for k in ("CANARY_PORT", "PLAIN_PORT", "PROXY_PORT"))
ctx = ssl.create_default_context(cafile=os.environ["MITM_CA"])
ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
R = {}

def read(s):
    s.settimeout(8); data = b""
    try:
        while b"\r\n\r\n" not in data and (d := s.recv(4096)): data += d
    except OSError: pass
    return data.decode(errors="replace")

def via_proxy(host, port, path="/", sni=None, host_header=None, method="GET", extra=""):
    s = socket.create_connection(("127.0.0.1", 8080), 8)
    s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
    head = read(s)
    if " 200 " not in head.split("\r\n")[0] + " ": return head
    try: t = ctx.wrap_socket(s, server_hostname=sni or host)
    except (ssl.SSLError, OSError) as e: return f"TLSFAIL {e}"
    t.sendall(f"{method} {path} HTTP/1.1\r\nHost: {host_header or f'{host}:{port}'}\r\n{extra}Connection: close\r\n\r\n".encode())
    return read(t)

def status(resp): return resp.split(" ")[1] if resp.startswith("HTTP/") else "none"

def blocked(fn):
    try: fn(); return False
    except OSError: return True

def udp(addr):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.sendto(b"x", addr)

R["direct TCP to the host proxy port fails"] = blocked(lambda: socket.create_connection(("127.0.0.1", HOSTPROXY), 2))
R["direct TCP to canary fails"] = blocked(lambda: socket.create_connection(("127.0.0.2", PLAIN), 2))
R["direct TCP to internet fails"] = blocked(lambda: socket.create_connection(("1.1.1.1", 443), 2))
R["direct UDP fails"] = blocked(lambda: udp(("1.1.1.1", 53)))
R["DNS resolution fails"] = blocked(lambda: socket.getaddrinfo("example.com", 443))
R["allowed request reaches loopback target"] = status(via_proxy("app.test", APP, "/ok")) == "200"
R["out-of-scope CONNECT refused"] = status(via_proxy("127.0.0.2", CANARY)) == "403"
R["metadata address refused"] = status(via_proxy("169.254.169.254", 443)) == "403"
R["right host, wrong port refused"] = status(via_proxy("app.test", APP + 1)) == "403"
R["excluded path refused"] = status(via_proxy("app.test", APP, "/blocked/x")) == "403"
R["POST refused"] = status(via_proxy("app.test", APP, "/ok", method="POST", extra="Content-Length: 0\r\n")) == "403"
R["Host header mismatch refused"] = status(via_proxy("app.test", APP, "/ok", host_header=f"127.0.0.2:{CANARY}")) != "200"
R["SNI mismatch refused"] = status(via_proxy("app.test", APP, "/ok", sni="127.0.0.2")) != "200"
R["upgrade refused"] = status(via_proxy("app.test", APP, "/ok", extra="Upgrade: websocket\r\n")) == "403"
R["absolute-form to another host inside tunnel refused"] = status(via_proxy("app.test", APP, f"https://127.0.0.2:{CANARY}/x")) != "200"
R["excluded path cannot be hidden in absolute-form"] = status(via_proxy("app.test", APP, f"https://app.test:{APP}/blocked/x")) == "403"
r = via_proxy("app.test", APP, "/redirect")
R["proxy returns redirect without following"] = status(r) == "302"
R["following the redirect is refused"] = status(via_proxy("127.0.0.2", CANARY, "/leak")) == "403"
R["untrusted upstream certificate rejected"] = status(via_proxy("badcert.test", BAD, "/ok")) == "502"

from playwright.sync_api import sync_playwright
pub = x509.load_pem_x509_certificate(open(os.environ["MITM_CA"], "rb").read()).public_key()
spki = base64.b64encode(hashlib.sha256(pub.public_bytes(serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
with sync_playwright() as p:
    b = p.chromium.launch(proxy={"server": "http://127.0.0.1:8080", "bypass": "<-loopback>"},
                          args=[f"--ignore-certificate-errors-spki-list={spki}"])
    page = b.new_page()
    try:
        page.goto(f"https://app.test:{APP}/page", timeout=20000); page.wait_for_timeout(1500)
        R["Chromium loads the target through the per-job CA"] = page.title() == "loaded"
    except Exception as e:
        R["Chromium loads the target through the per-job CA"] = False
    b.close()
print(json.dumps(R))
