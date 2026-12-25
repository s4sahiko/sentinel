"""M0 spikes 1-4. Needs Linux and root (for `unshare -n`). Uses only local hostile test servers."""
import datetime as dt, http.server, json, os, socket, ssl, subprocess, sys, tempfile, threading, time
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from sandbox import forward

HERE = Path(__file__).parent
TMP = Path(tempfile.mkdtemp())

def cert(name, issuer=None, key_out=None):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(subject)
         .issuer_name(issuer[0].subject if issuer else subject).public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=2))
         .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False))
    signer = issuer[1] if issuer else key
    b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), False)
    if issuer:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
    else:
        b = b.add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), True)
    c = b.sign(signer, hashes.SHA256())
    (TMP / f"{name}.pem").write_bytes(c.public_bytes(serialization.Encoding.PEM))
    (TMP / f"{name}.key").write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return c, key

class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, ip, certname=None):
        self.connections, self.requests, self.snis = 0, [], []
        super().__init__((ip, 0), Handler)
        if certname:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(TMP / f"{certname}.pem", TMP / f"{certname}.key")
            ctx.sni_callback = lambda s, name, c: self.snis.append(name)
            self.socket = ctx.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=self.serve_forever, daemon=True).start()
    def get_request(self):
        self.connections += 1
        return super().get_request()
    def handle_error(self, *a): pass

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.server.requests.append((self.path, self.headers.get("Host")))
        if self.path == "/redirect":
            self.send_response(302); self.send_header("Location", os.environ["CANARY_URL"])
            self.send_header("Content-Length", "0"); self.end_headers(); return
        if self.path == "/page":
            body = (f"<title>loaded</title><script>fetch('{os.environ['CANARY_URL']}').catch(()=>0);"
                    f"fetch('http://127.0.0.2:{os.environ['CANARY_PLAIN_PORT']}/x').catch(()=>0)</script>").encode()
            ctype = "text/html"
        else:
            body, ctype = b"ok", "text/plain"
        self.send_response(200); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]

def main():
    ca = cert("Test CA")
    cert("app.test", issuer=ca)
    cert("badcert.test")            # self-signed: upstream verification must reject it
    cert("canary.test", issuer=ca)
    app = Server("127.0.0.1", "app.test")
    bad = Server("127.0.0.1", "badcert.test")
    canary = Server("127.0.0.2", "canary.test")
    plain = Server("127.0.0.2")
    os.environ.update(CANARY_URL=f"https://127.0.0.2:{canary.server_port}/leak",
                      CANARY_PLAIN_PORT=str(plain.server_port))
    env = dict(os.environ, APP_PORT=str(app.server_port), BAD_PORT=str(bad.server_port))
    proxy_port = free_port()
    conf = TMP / "mitm"
    proxy = subprocess.Popen(["mitmdump", "-q", "-s", str(HERE / "policy_addon.py"),
        "--listen-host", "127.0.0.1", "-p", str(proxy_port), "--set", f"confdir={conf}",
        "--set", "connection_strategy=lazy", "--set", "http2=false", "--set", "upstream_cert=false",
        "--set", f"ssl_verify_upstream_trusted_ca={TMP/'Test CA.pem'}"], env=env,
        stdout=(TMP / "proxy.log").open("w"), stderr=subprocess.STDOUT)
    try:
        ca_pem = conf / "mitmproxy-ca-cert.pem"
        for _ in range(100):
            if ca_pem.exists():
                try: socket.create_connection(("127.0.0.1", proxy_port), 0.2).close(); break
                except OSError: pass
            time.sleep(0.1)
        sock_path = str(TMP / "job.sock")
        relay = socket.socket(socket.AF_UNIX); relay.bind(sock_path); relay.listen()
        threading.Thread(target=forward, args=(relay, lambda: socket.create_connection(("127.0.0.1", proxy_port))),
                         daemon=True).start()
        probe_env = dict(env, MITM_CA=str(ca_pem), CANARY_PORT=str(canary.server_port),
                         PLAIN_PORT=str(plain.server_port), PROXY_PORT=str(proxy_port))
        before = app.connections
        out = subprocess.run(["unshare", "-n", sys.executable, str(HERE / "sandbox.py"), sock_path,
                              sys.executable, str(HERE / "probe.py")], env=probe_env,
                             capture_output=True, text=True, timeout=180)
        if out.returncode:
            print(out.stdout, out.stderr, (TMP / "proxy.log").read_text()[-3000:]); sys.exit(1)
        results = json.loads(out.stdout.strip().splitlines()[-1])
        time.sleep(0.5)
        # connection-timing and reuse checks, sent straight to the proxy from the host
        def ask(path, host="app.test"):
            raw = socket.create_connection(("127.0.0.1", proxy_port), 8)
            raw.sendall(f"CONNECT {host}:{app.server_port} HTTP/1.1\r\nHost: {host}:{app.server_port}\r\n\r\n".encode())
            if b" 200 " not in raw.recv(4096): return b"refused"
            c = ssl.create_default_context(cafile=str(ca_pem)); c.verify_flags &= ~ssl.VERIFY_X509_STRICT
            t = c.wrap_socket(raw, server_hostname=host)
            t.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}:{app.server_port}\r\nConnection: close\r\n\r\n".encode())
            data = t.recv(4096); t.close(); return data
        time.sleep(0.3); n = app.connections
        ask("/blocked/x"); time.sleep(0.5)
        results["denied request opens no upstream connection"] = app.connections == n
        app.snis.clear(); n = app.connections
        ask("/ok"); ask("/ok"); time.sleep(0.3)
        results["separate client connections do not share an upstream connection"] = app.connections == n + 2
        results["canary receives zero connections"] = canary.connections == 0 and plain.connections == 0
        results["upstream SNI is the hostname, not the IP"] = set(app.snis) == {"app.test"}
        results["upstream Host header preserved"] = all(h == f"app.test:{app.server_port}" for _, h in app.requests)
        results["denied paths never reach the target"] = not any(p.startswith("/blocked") for p, _ in app.requests)
        results["bad certificate: no request delivered"] = bad.requests == []
        for k, v in results.items():
            print("PASS" if v else "FAIL", k)
        print(f"{sum(results.values())}/{len(results)} passed")
        sys.exit(0 if all(results.values()) else 1)
    finally:
        proxy.terminate()

if __name__ == "__main__":
    main()
