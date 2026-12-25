"""No-network sandbox built on Linux network namespaces.

This isolates the NETWORK only. It does not restrict the filesystem as the approved container design would,
so it must be chosen explicitly by the operator (`--sandbox netns`).
"""
import os
import shutil
import subprocess


class Unavailable(Exception):
    code = "TOOL_UNAVAILABLE"


def prefix(backend: str) -> list[str]:
    if backend == "none":
        return []
    if backend != "netns":
        raise Unavailable("no sandbox selected")
    args = ["unshare", "-n"] if os.geteuid() == 0 else ["unshare", "-rn"]
    if not shutil.which("unshare") or subprocess.run([*args, "true"], capture_output=True).returncode:
        raise Unavailable("network namespaces are not available")
    return args
