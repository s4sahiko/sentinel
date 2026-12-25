"""One job = one ticketed proxy run, as a subprocess so it can be killed on stop."""
import json
import multiprocessing
import os
import signal
from pathlib import Path

from sentinel.core.egress.proxy import JobProxy


def _run(ticket: dict, func_path: str, out_path: str) -> None:
    import importlib
    module_name, func_name = func_path.rsplit(":", 1)
    func = getattr(importlib.import_module(module_name), func_name)
    try:
        with JobProxy(ticket) as proxy:
            result = func(proxy, ticket)
        Path(out_path).write_text(json.dumps({"ok": True, "result": result}))
    except Exception as e:
        Path(out_path).write_text(json.dumps({"ok": False, "error": str(e)}))


class Job:
    """func_path: 'module:function' taking (proxy, ticket) and returning JSON-able data."""

    def __init__(self, ticket: dict, func_path: str, out_path: str):
        self.process = multiprocessing.get_context("spawn").Process(target=_run, args=(ticket, func_path, out_path))
        self.out_path = out_path

    def start(self) -> None:
        self.process.start()

    def stop(self) -> None:
        if self.process.is_alive():
            os.kill(self.process.pid, signal.SIGKILL)

    def join(self, timeout: float | None = None) -> dict | None:
        self.process.join(timeout)
        if self.process.is_alive():
            return None
        try:
            return json.loads(Path(self.out_path).read_text())
        except (OSError, ValueError):
            return {"ok": False, "error": "job produced no result"}
