# SENTINEL: Architecture Changelog

## v0.3 (M0 results)
- Proxy refuses foreign authority in request targets; HTTP/2 off.
- Scanners run on a staged copy with suppression disabled and an explicit file list.
- A scanner that cannot load its data is a failure, not a clean result.

## v0.2 (24 December 2026), from v0.1
| Area | v0.1 | v0.2 | Why |
|---|---|---|---|
| Lifecycle | Draft, Authorized, Discovered and others | Ten states, four terminal; discovery became a `phase` | Unambiguous recovery |
| Retest and validate | Same assessment, immediate result | Verification assessment if the original is terminal; asynchronous | Terminal means terminal |
| Recovery | Skip writes unless re-approved | Intent journal, never replay state changes, revalidate on resume | Crash safety |
| GET | Allowed method | Classified; unknown is state-changing | GET can write |
| Scope file | Allowed methods and write exceptions | No write exceptions; signed addresses, data mode; version 2.0 | Writes need bound approval |
| Login | Write exception in scope | Needs approval | Creates state |
| Approvals | Loosely described | Ed25519-signed, single use, hash bound | Integrity and replay |
| Private network | Loopback or container only | Also exact signed LAN and staging addresses | Required use case |
| Egress | Sandbox network with proxy route | No network; per-job socket; lazy connect; no redirect following | Enforceability |
| Tool schemas | 1.0 | 2.0: versioned inputs, `target` union, limits, categorized errors, structured stop target. Still 12 tools | Misuse resistance |
| Privacy | Redacted excerpts to agent | `local_only` default, two opt-in modes, per-client ceiling | No source sent by default |
| Credentials | Encrypted at rest | Memory only | Workable key handling |
| OSV lookup | Online by default | Offline database | No package names sent |
| MCP and providers | Short table | Local and remote design, ChatGPT tunnel requirements, schema adaptation | Accuracy |
| Scanners | Pinning mentioned | Per-tool controls, `tools.lock`, update policy | Supply chain |
| CLI | Approve, accounts, stop, purge | Adds resume, pause, cancel, finish, show, keys, audit, report | Operator lifecycle and no-LLM use |
| Milestones | M1 to M6 | M0 to M8; spikes first; MCP now M4, after the safety foundation | Foundations first |
| Live Supabase and Firebase | Not stated | Hosted projects excluded from MVP; emulators | Third-party origins are blocked |

New documents: ARCHITECTURE_REVIEW, ARCHITECTURE_CHANGELOG, ASSESSMENT_STATE_MACHINE, APPROVAL_SECURITY_MODEL, EGRESS_SECURITY_MODEL, DATA_PRIVACY_MODEL.

No planned feature was removed.
