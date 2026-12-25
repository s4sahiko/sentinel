"""Start the sandboxed browser behind a relay socket to the job proxy.

This module itself has no optional dependencies. Only the subprocess it launches (browse.py)
needs Playwright, and only when live discovery is actually used — so importing this module,
or calling browse() without Playwright installed, fails cleanly with ConnectionError rather
than breaking the rest of the engine.
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from sentinel.core import sandbox
from sentinel.core.pipe import forward


def browse(proxy, origin: str, backend: str, registry: list) -> dict:
    work = Path(tempfile.mkdtemp(prefix="sentinel-br-"))
    relay = socket.socket(socket.AF_UNIX)
    relay.bind(str(work / "s"))
    relay.listen()

    def connect():
        return socket.create_connection(("127.0.0.1", proxy.port))

    threading.Thread(target=forward, args=(relay, connect), daemon=True).start()
    (work / "job.json").write_text(json.dumps({"socket": str(work / "s"), "ca": str(proxy.ca), "auth": proxy.auth, "origin": origin}))
    command = sandbox.prefix(backend) + [sys.executable, str(Path(__file__).with_name("browse.py")), str(work / "job.json")]
    env = {k: os.environ[k] for k in ("PATH", "HOME", "PLAYWRIGHT_BROWSERS_PATH") if k in os.environ}
    # Find the directory sentinel itself was imported from, in case it's a src-layout dev install
    # not on the subprocess's default path, and forward any existing PYTHONPATH too.
    src_root = str(Path(__import__("sentinel").__file__).resolve().parents[1])
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [os.environ.get("PYTHONPATH", ""), src_root]))
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, start_new_session=True)
    registry.append(process)
    try:
        out, errs = process.communicate(timeout=180)
        if process.returncode != 0:
            raise ConnectionError(f"browser discovery exited {process.returncode}: {errs.decode(errors='replace')[-500:]}")
        return json.loads(out.decode().strip().splitlines()[-1])
    except (subprocess.TimeoutExpired, ValueError, IndexError) as e:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        raise ConnectionError(f"browser discovery failed: {e}") from e
    finally:
        relay.close()
        shutil.rmtree(work, ignore_errors=True)
