"""Pinned third-party scanners: verified before every run, run without network on a staged copy."""
import hashlib
import io
import json
import os
import shutil
import subprocess
import shutil
import tarfile
import tempfile
from contextlib import contextmanager
import urllib.request
from pathlib import Path

from sentinel.core import sandbox

GH = "https://github.com"
LOCK = {
    "opengrep": {"sha256": "46e8133cc490f9f50518061590ce2f6be5a08afaeda034471c0ceda4b3899808", "version": "v1.33.1", "url": f"{GH}/opengrep/opengrep/releases/download/v1.33.1/opengrep_manylinux_x86"},
    "betterleaks": {"sha256": "c174b42d7aa60caf58c0c3e555c0e4bed01fe6b0d99a412bce777b5af4ce913e", "binary_sha256": "506082605cad984abd6ecf979a5f00fd6d701bc3ab2104a6029b1d068b3e320c", "version": "v1.10.1", "url": f"{GH}/betterleaks/betterleaks/releases/download/v1.10.1/betterleaks_1.10.1_linux_x64.tar.gz", "member": "betterleaks"},
    "osv-scanner": {"sha256": "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8", "version": "v2.7.1", "url": f"{GH}/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64"},
}
RULES = Path(__file__).resolve().parents[1] / "modules" / "vibe_guard" / "rules.yml"
CONTROL = {".semgrepignore", ".gitignore", ".semgrepconfig", ".semgrepconfig.yml", ".betterleaksignore", ".gitleaksignore",
           ".betterleaks.toml", ".gitleaks.toml", "osv-scanner.toml"}
SKIP_DIRS = {".git", "node_modules", ".next", "dist", "build", ".venv", "venv", "__pycache__"}
CODE = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py"}


class ToolError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def install(home: Path, name: str, data: bytes | None = None) -> None:
    spec = LOCK[name]
    if data is None:
        data = urllib.request.urlopen(spec["url"], timeout=300).read()
    if hashlib.sha256(data).hexdigest() != spec["sha256"]:
        raise ToolError("TOOL_INTEGRITY_FAILED", f"{name}: download does not match the pinned digest")
    if member := spec.get("member"):
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            data = archive.extractfile(member).read()
    target = home / "tools" / name
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    target.write_bytes(data)
    target.chmod(0o700)


def binary(home: Path, name: str) -> Path:
    path = home / "tools" / name
    if not path.exists():
        raise ToolError("TOOL_UNAVAILABLE", f"{name} is not installed")
    expected = LOCK[name].get("binary_sha256") or LOCK[name]["sha256"]
    if sha256(path) != expected:
        raise ToolError("TOOL_INTEGRITY_FAILED", f"{name} does not match the pinned digest")
    return path


def stage(repository: Path) -> tuple[Path, list[str], int]:
    """Copy regular files only, without the repository's scanner control files. Returns (dir, files, skipped)."""
    root = repository.resolve(strict=True)
    out = Path(tempfile.mkdtemp(prefix="sentinel-src-"))
    files, skipped, total = [], 0, 0
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not (Path(folder) / d).is_symlink()]
        for n in names:
            source = Path(folder) / n
            if n in CONTROL:
                continue
            if source.is_symlink() or not source.is_file() or source.stat().st_size > 2_000_000 or total > 200_000_000:
                skipped += 1
                continue
            relative = source.relative_to(root)
            (out / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, out / relative)
            total += source.stat().st_size
            files.append(str(relative))
    return out, sorted(files), skipped


def _run(args: list[str], cwd: Path, backend: str, ok=(0,), registry: list | None = None) -> None:
    process = subprocess.Popen(sandbox.prefix(backend) + args, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               env={"PATH": "/usr/bin:/bin", "HOME": str(cwd)}, start_new_session=True)
    if registry is not None:
        registry.append(process)
    try:
        code = process.wait(timeout=240)
    except subprocess.TimeoutExpired:
        process.kill()
        raise ToolError("SCANNER_FAILED", "scanner timed out") from None
    if code not in ok:
        raise ToolError("SCANNER_FAILED", f"scanner exited with {code}")


@contextmanager
def scratch():
    d = Path(tempfile.mkdtemp(prefix="sentinel-scan-"))
    try:
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _report(path: Path):
    try:
        if path.stat().st_size > 20_000_000:
            raise ToolError("SCANNER_FAILED", "report too large")
        return json.loads(path.read_text() or "null")
    except (OSError, json.JSONDecodeError):
        raise ToolError("SCANNER_FAILED", "no readable report") from None


def opengrep(home, src, files, backend, registry=None) -> list[tuple[str, str, int]]:
    code = [f"./{f}" for f in files if Path(f).suffix in CODE]
    results = []
    with scratch() as work:
        out = work / "og.json"
        for i in range(0, len(code), 200):
            _run([str(binary(home, "opengrep")), "scan", "-f", str(RULES), "--json", f"--output={out}", "--disable-nosem",
                  "--disable-version-check", *code[i:i + 200]], src, backend, registry=registry)
            for r in _report(out)["results"]:
                rule = r["check_id"].split(".")
                rule_id = next(p for p in rule if p.startswith("vg-"))
                results.append((rule_id, r["path"].removeprefix("./"), r["start"]["line"]))
    return results


def betterleaks(home, src, backend, registry=None) -> list[tuple[str, str, int]]:
    with scratch() as work:
        _run([str(binary(home, "betterleaks")), "dir", ".", "--no-banner", "-f", "json", "-r", str(work / "bl.json"), "--redact",
              "--ignore-gitleaks-allow", "-i", str(work), "--exit-code", "0"], src, backend, registry=registry)
        return [("secret", x["File"], x["StartLine"]) for x in (_report(work / "bl.json") or [])]


def parse_osv(report: dict, root: str) -> list[tuple[str, str, int]]:
    found = []
    for result in report.get("results", []):
        source = result["source"]["path"].removeprefix(root).lstrip("/")
        for package in result.get("packages", []):
            if package.get("vulnerabilities"):
                found.append(("dependency", f"{source}: {package['package']['name']}@{package['package']['version']}", 0))
    return found


def osv(home, src, backend, registry=None) -> list[tuple[str, str, int]]:
    """Needs a local OSV database. A missing database is a failure, never a clean result."""
    tool = str(binary(home, "osv-scanner"))
    database = home / "osv-db"
    with scratch() as work:
        out = work / "osv.json"
        _run(["env", f"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY={database}", tool, "scan", "source", "-r", "--offline", "--format", "json",
              f"--output={out}", "."], src, backend, ok=(0, 1), registry=registry)
        return parse_osv(_report(out), str(src))
