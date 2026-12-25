"""Start a per-job proxy and send engine requests through it."""
import ctypes
import json
import os
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

SRC = str(Path(__file__).resolve().parents[3])


def _die_with_parent():
    ctypes.CDLL(None).prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG: fail closed if the engine dies


class JobProxy:
    def __init__(self, ticket: dict):
        self.ticket = ticket

    def __enter__(self):
        self.dir = Path(tempfile.mkdtemp(prefix="sentinel-job-"))
        ticket = dict(self.ticket, decisions=str(self.dir / "decisions.log"))
        (self.dir / "ticket.json").write_text(json.dumps(ticket))
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.auth = ("job", secrets.token_urlsafe(24))
        env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": SRC, "SENTINEL_TICKET": str(self.dir / "ticket.json")}
        mitmdump = shutil.which("mitmdump") or str(Path(sys.executable).parent / "mitmdump")
        args = [mitmdump, "-q", "-s", str(Path(__file__).with_name("addon.py")),
                "--listen-host", "127.0.0.1", "-p", str(self.port), "--set", f"confdir={self.dir / 'ca'}",
                "--set", "connection_strategy=lazy", "--set", "http2=false", "--set", "upstream_cert=false",
                "--set", f"proxyauth={self.auth[0]}:{self.auth[1]}"]
        if self.ticket.get("trusted_ca"):
            args += ["--set", f"ssl_verify_upstream_trusted_ca={self.ticket['trusted_ca']}"]
        self.log = (self.dir / "proxy.log").open("w")
        self.process = subprocess.Popen(args, env=env, stdout=self.log, stderr=subprocess.STDOUT, preexec_fn=_die_with_parent)
        self.ca = self.dir / "ca" / "mitmproxy-ca-cert.pem"
        for _ in range(150):
            if self.process.poll() is not None:
                break
            if self.ca.exists():
                try:
                    socket.create_connection(("127.0.0.1", self.port), 0.2).close()
                    return self
                except OSError:
                    pass
            time.sleep(0.1)
        self.__exit__()
        raise RuntimeError("egress proxy did not start")

    def request(self, method: str, path: str, headers: dict | None = None, body: bytes = b"") -> httpx.Response:
        context = ssl.create_default_context(cafile=str(self.ca))
        context.verify_flags &= ~ssl.VERIFY_X509_STRICT
        proxy = httpx.Proxy(f"http://127.0.0.1:{self.port}", auth=self.auth)
        with httpx.Client(proxy=proxy, verify=context, trust_env=False, follow_redirects=False,
                          timeout=self.ticket.get("timeout_s", 10)) as client:
            return client.request(method, self.ticket["origin"] + path, headers=headers, content=body or None)

    def decisions(self) -> list[dict]:
        log = self.dir / "decisions.log"
        return [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []

    def __exit__(self, *exc):
        self.process.kill()
        self.process.wait()
        self.log.close()
        shutil.rmtree(self.dir, ignore_errors=True)
