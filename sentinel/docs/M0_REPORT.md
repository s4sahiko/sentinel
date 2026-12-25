# M0 feasibility report (24 December 2026)

Environment: Linux 6.18, Python 3.12.3, root, mitmproxy 12.3.2, Chromium 159 (Playwright 1.63.0). No Docker or Podman.

Run spikes 1 to 4 with `python3 spikes/run_spikes.py` (Linux, root). Result: 27 of 27 checks pass.

| Spike | Result | Not covered |
|---|---|---|
| 1. No-network sandbox reaches proxy through a Unix socket | Works with a network namespace, wired into the real engine (M3/M4) | **Rootless Podman and Docker still not tested** |
| 2. Decide before connecting, pin IP, keep SNI and verification | Works, with the fixes below | HTTP/2 disabled, not tested |
| 3. Playwright in the sandbox with a proxy CA | Works | Ran as root, so without Chromium's own sandbox |
| 4. Proxy reaches a loopback-only server | Works on the host | Proxy inside a container not considered |
| 5. Scanners offline | Opengrep 1.33.1 and Betterleaks 1.10.1 work with no network | **OSV-Scanner 2.7.1 database could not be downloaded here, so offline lookup is unverified** |

Binaries matched the SHA-256 published on their release pages. Signatures were not checked.

## Findings that change the design
1. **Foreign authority inside a tunnel.** `GET https://other-host/x` sent inside an allowed tunnel was forwarded to the allowed server with the foreign name intact. A target acting as a reverse proxy could route on it. Fix: refuse any non-empty authority or non-origin-form target.
2. **A repository can hide its own flaws.** `.semgrepignore`, `nosemgrep`, `.betterleaksignore`, `.gitleaksignore` and `gitleaks:allow` suppressed findings by default. Fix: scan a staged copy without control files, use `--disable-nosem` and `--ignore-gitleaks-allow`, point the ignore path at an empty directory.
3. **Opengrep skips `tests/` and similar by default.** Fix: the engine passes an explicit file list and reports what it excluded.
4. **OSV-Scanner without a database prints a zero-vulnerability summary** and exits 127. The adapter must report `SCANNER_FAILED`, never "no finding".

Findings 2 to 4 are observations from manual commands with a small fixture. They become automated tests in M5.

## Addendum: M1 to M4 build (same session)

Building the real engine on top of these spikes surfaced several bugs the spikes themselves didn't
exercise (nested transactions, sqlite thread affinity, invalid YAML, unbounded temp-directory growth,
a module-level `main()` call, an indirect Playwright import breaking engine startup, a misconfigured
`pyproject.toml`). All are listed and fixed in `FEATURE_STATUS.md`. The full test suite (83 tests)
passes repeatedly in the full environment, and degrades to 59 passed / 13 skipped — not failed —
in a minimal install without `mitmproxy`/`playwright`.
