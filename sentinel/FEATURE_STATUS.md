# Feature status (end of this build session)

SENTINEL can audit a repository and run a safe live assessment of a signed local target end to end,
through 12 MCP tools, with authorization, approvals, egress enforcement and crash-safe recovery.
It cannot do everything described in the architecture yet. Read the limitations column, not just the status column.

| Feature | Module | Status | Tests | Limitations |
|---|---|---|---|---|
| Tool input models (12 tools) | `schemas/tools.py` | Implemented | `test_schemas.py` differential vs. approved schemas | Inputs only; no separate output models |
| Assessment lifecycle | `core/assessment_state.py` | Implemented | `test_state.py`: every (state, actor) pair, random walks, concurrency | Verification-run branching (parent_id) not built |
| Request journal, budget, crash recovery | `core/journal.py` | Implemented | `test_journal_audit.py`, kill-mid-request test | |
| Audit log | `core/audit.py` | Implemented, not yet signature-anchored | `test_journal_audit.py` | Unanchored truncation of the newest entries is undetectable |
| Key generation, scope and approval signing | `core/policy/keys.py`, `core/approvals.py` | Implemented | `test_policy.py` | No key rotation command yet |
| Destination, path and side-effect classification | `core/policy/net.py`, `side_effects.py` | Implemented | `test_policy.py` | Classification is heuristic; see SECURITY_DESIGN 5.4 |
| Egress proxy (scope, budget, stop, no replay, no redirect-follow) | `core/egress/` | Implemented | `test_egress.py` against a live mitmproxy | Needs Linux; Docker/Podman untested, only network namespaces |
| Sandbox | `core/sandbox.py` | Partial | `test_egress.py`, M0 spikes | Isolates the network only, not the filesystem; `netns` backend only |
| MCP server (12 tools), privacy filter, typed errors | `adapters/mcp/server.py`, `privacy_filter.py` | Implemented | `test_server.py`, full tool-by-tool flow | Not yet run inside an actual MCP transport or a real agent client |
| Operator CLI | `cli/main.py` | Partial | Manual only, no automated tests | `audit`/`show`/`stop` work; `discover`/`report`/`accounts`/`resume`/`keys rotate`/`finish`/`purge` are missing |
| Repository audit: static analysis, secrets, dependencies | `integrations/tools.py` | Implemented | `test_server.py` against a seeded vulnerable fixture and a clean twin | OSV-Scanner needs a local database not fetched in this build; it correctly reports a failed check rather than "no finding" |
| VIBE GUARD rule set (~15 rules: JWT, SQL strings, eval, unsafe HTML, CORS, client-trusted id, public secrets, debug mode, cookies, TLS off, Supabase RLS, Firebase rules) | `modules/vibe_guard/` | Implemented, narrow | Covered by the above | JS/TS and Python only; pattern-based, so it will miss cross-file cases and can false-positive |
| Live discovery: passive page load, header/cookie checks, approved active checks (.env, .git, CORS) | `modules/live/checks.py` | Implemented | `test_server.py` against the vulnerable fixture | Single entry page for the passive/active checks |
| Sandboxed browser crawl for route inventory | `modules/live/discovery.py`, `browse.py` | Implemented, best-effort | `test_server.py::test_crawled_inventory_is_gated_by_data_mode` | Inventory only, not a finding source; failure is swallowed and inventory stays empty; needs Playwright installed (`pip install sentinel-sec[live]`) |
| Access-control (BOLA/IDOR) validator | — | **Not implemented** | | Planned M7 in MVP_PLAN |
| FIX VERIFY / retest | `engine.retest` | **Not implemented** | | Raises `NOT_SUPPORTED` explicitly, never a false result |
| Reports (Markdown, JSON, coverage matrix) | `core/report.py` | Implemented, narrow | Exercised via `generate()` | Coverage matrix only covers configuration/dependency/secret categories so far; no HTML or PDF |
| Combined assessment, CI/CD gate, further vulnerability modules (injection, XSS, CSRF, SSRF, upload, rate limiting, business logic), more agent adapters | — | **Not implemented** | | Post-MVP roadmap, unchanged from the approved plan |
| Native Windows | — | Unsupported | | |

## Bugs found and fixed during this build (not merely designed around)
1. `opengrep`/`osv-scanner` CLI flags that don't exist (`--metrics=off`) silently broke scanning.
2. The VIBE GUARD rule file's flow-style YAML mis-parsed `...` as null, invalidating every multi-pattern rule; rewritten in block style.
3. `sqlite3` connections are thread-bound by default; dispatching tool calls via `asyncio.to_thread` crashed every call. Fixed with `check_same_thread=False`, serialized through the existing transaction lock.
4. A nested `BEGIN IMMEDIATE` inside `Orchestrator.initialize` crashed assessment creation.
5. `audit_repository` never deleted the staged copy of the scanned source code; likewise three scanner report directories and the browser relay directory. All were unbounded disk leaks; fixed with `finally`/context-manager cleanup, confirmed by three repeated full test runs leaving no temp directories behind.
6. `browse.py` ran `main()` at import time, crashing anything that merely imported the module.
7. `discovery.py` (which runs in the main engine process) imported Playwright indirectly through `browse.py`, so the engine could not even attempt live discovery without Playwright installed, rather than failing just that one step. Fixed by extracting the shared socket-forwarding helper into a dependency-free `core/pipe.py`.
8. The sandboxed browser subprocess didn't inherit `PYTHONPATH`, so it couldn't import `sentinel` in this dev layout.
9. `cryptography`, `httpx` and `rfc8785` were misclassified as optional "spike" dependencies in `pyproject.toml`, even though core signing and the proxy client need them unconditionally. Reclassified as required; only `mitmproxy`/`playwright` (needed for live testing) stay optional, under `[live]`.

Each of these was caught by actually running the code against fixtures and a clean install, not by inspection.

## Known-correct behavior that looks like a bug but isn't
- A low-entropy secret in a test fixture was not detected; this is the real scanner's entropy heuristic working as intended, not an integration defect.
- OSV-Scanner reports a failed check (not "no finding") when no offline database is present, by design (see M0_REPORT.md finding 4).
