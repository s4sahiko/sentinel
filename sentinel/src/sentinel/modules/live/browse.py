"""Runs INSIDE the no-network sandbox: forwards to the proxy socket and browses the target."""
import base64
import hashlib
import json
import socket
import sys
import threading
from urllib.parse import urljoin, urlsplit

from sentinel.core.pipe import forward
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from playwright.sync_api import sync_playwright


def loopback_up():
    import fcntl
    import struct
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    flags = struct.unpack("16sh", fcntl.ioctl(s, 0x8913, struct.pack("16sh", b"lo", 0))[:18])[1]
    fcntl.ioctl(s, 0x8914, struct.pack("16sh", b"lo", flags | 1))


def main():
    job = json.loads(open(sys.argv[1]).read())
    try:
        loopback_up()
    except OSError:
        pass
    server = socket.create_server(("127.0.0.1", 0))
    proxy_port = server.getsockname()[1]
    def connect():
        u = socket.socket(socket.AF_UNIX)
        u.connect(job["socket"])
        return u
    threading.Thread(target=forward, args=(server, connect), daemon=True).start()
    public = x509.load_pem_x509_certificate(open(job["ca"], "rb").read()).public_key()
    spki = base64.b64encode(hashlib.sha256(public.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
    origin, queue, seen, routes, forms = job["origin"], ["/"], set(), set(), []
    with sync_playwright() as p:
        browser = p.chromium.launch(
            proxy={"server": f"http://127.0.0.1:{proxy_port}", "bypass": "<-loopback>", "username": job["auth"][0], "password": job["auth"][1]},
            args=[f"--ignore-certificate-errors-spki-list={spki}"])
        context = browser.new_context(accept_downloads=False, service_workers="block")
        page = context.new_page()
        page.on("request", lambda r: routes.add(f"{r.method} {urlsplit(r.url).path}") if len(routes) < 200 else None)
        while queue and len(seen) < 25:
            path = queue.pop(0)
            seen.add(path)
            try:
                response = page.goto(origin + path, timeout=15000)
                page.wait_for_timeout(500)
                if not response or response.status >= 400:
                    continue
                links = page.eval_on_selector_all("a[href]", "e => e.map(a => a.href)")
                forms += page.eval_on_selector_all("form", "e => e.map(f => (f.method||'get').toUpperCase()+' '+new URL(f.action, location).pathname)")
            except Exception:
                continue
            for link in links:
                target = urlsplit(urljoin(origin, link))
                same = f"{target.scheme}://{target.netloc}" in (origin, origin.removesuffix(":80").removesuffix(":443"))
                if same and not target.query and target.path not in seen and target.path not in queue:
                    routes.add(f"GET {target.path}")
                    queue.append(target.path)
        browser.close()
    print(json.dumps({"routes": sorted(routes), "forms": sorted(set(forms))}))


if __name__ == "__main__":
    main()
