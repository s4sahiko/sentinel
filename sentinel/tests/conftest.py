"""Shared fixtures. install_tools uses the binaries fetched and digest-verified in M0/M1
(see docs/M0_REPORT.md) rather than re-downloading them in every test run."""
from pathlib import Path

import pytest

from sentinel.integrations import tools

CACHE = Path("/home/claude/tools")
RAW = {"opengrep": "opengrep_manylinux_x86", "betterleaks": "betterleaks_1.10.1_linux_x64.tar.gz", "osv-scanner": "osv-scanner_linux_amd64"}


@pytest.fixture
def install_tools():
    def _install(home: Path) -> None:
        for name, filename in RAW.items():
            source = CACHE / filename
            if not source.exists():
                pytest.skip(f"{name} binary not present in the tool cache")
            tools.install(home, name, data=source.read_bytes())
    return _install
