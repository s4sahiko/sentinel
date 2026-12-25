# SENTINEL: MVP Plan

## 1. Goal
One developer, on Linux, with a JS/TS or Python web app, can audit the repository and safely test the running app for common high-impact mistakes, through Claude Code, Codex or the CLI alone.

## 2. Included
| Area | Scope |
|---|---|
| Stacks | Next.js, Express, FastAPI; Supabase and Firebase rules |
| Repository | Technology detection, Opengrep, Betterleaks, OSV-Scanner |
| VIBE GUARD (about 20 rules) | Missing route auth, client-trusted user id, unverified JWT, SQL string building, unsafe HTML sinks, secret in client bundle, Supabase service key exposure, missing RLS, open Firebase rules, wildcard CORS with credentials, debug mode, insecure cookies |
| Live | Scoped discovery (Playwright), security headers, cookie flags, CORS, exposed `.env`/`.git`/source maps, verbose errors; local, private and public authorized targets |
| Access control | Two-account BOLA/IDOR and missing authentication on operator-approved read endpoints |
| Foundation | Signed scope, side-effect policy, bound approvals, egress proxy, lifecycle, strict schemas, evidence integrity, `local_only` default, audit log |
| Retest | Single finding |
| Reports | Markdown, JSON, coverage matrix |
| Interface | 12 MCP tools, CLI, SKILL.md |

## 3. Excluded from MVP
Injection and XSS attacks (static detection only), CSRF, SSRF, file upload, rate-limit probing, business logic, ZAP and Nuclei active scans, combined correlation, CI/CD, HTML and PDF reports, remote MCP, ChatGPT web and Gemini adapters, native Windows (WSL2 expected to work, untested until verified), live testing against hosted Supabase or Firebase (use local emulators), WebSocket testing, Java, PHP and Go.

`sentinel_get_capabilities` reports these as planned or unsupported.

## 4. Dependencies
Python 3.12+, rootless Podman or Docker, `mcp` v2, Pydantic v2, `cryptography`, mitmproxy, Playwright, Opengrep, Betterleaks, OSV-Scanner. OSV-Scanner uses a downloaded offline database.

## 5. Milestones
| M | Deliverable | Depends on | Done when |
|---|---|---|---|
| M0 | Throwaway feasibility spikes (section 5.1) | none | Each answered yes, or a redesign is proposed for approval |
| M1 | Strict models, lifecycle, journal, audit log | M0 | Transition and recovery tests pass |
| M2 | Scope and approval signing, side-effect policy | M1 | Tamper, replay and classification tests pass |
| M3 | Egress proxy, sandboxing, stop | M2 | Hostile egress suite: zero canary hits |
| M4 | Thin MCP server, CLI, data mode filter | M2, M3 | Claude Code completes a dry run; canary leak tests pass |
| M5 | Repository audit and VIBE GUARD | M4 | Seeded fixture targets met |
| M6 | Live discovery and configuration checks | M4 | Inventory matches fixture routes under both page-load settings |
| M7 | Access-control validator | M6 | Finds seeded BOLA, silent on patched twin |
| M8 | Retest, reports, SKILL.md, docs, release | M5, M7 | Full journey works on a clean machine |

No detection module starts before M1 to M4 pass.

### 5.1 M0 spikes
1. A no-network container reaches the host proxy through a mounted socket, rootless Podman and Docker.
2. mitmproxy decides before connecting upstream, connects to a chosen IP with correct SNI and verification, and does not reuse connections across origins.
3. Playwright runs in that sandbox with a per-job CA.
4. The host proxy reaches a dev server bound to loopback.
5. OSV-Scanner, Opengrep and Betterleaks run fully offline.

## 6. Testing strategy
- Unit tests for every policy rule, including path normalisation and address parsing.
- Adversarial safety suite: redirect escape, DNS rebinding, IPv6 and encoded IP forms, forged or edited scope, approval replay, side-effecting GET endpoints, crash between intent and outcome, data-mode canaries, injection text in pages, sandbox bypass attempts.
- Paired fixtures: a vulnerable app and a patched twin.
- OWASP Juice Shop and crAPI as isolated smoke tests, not as accuracy claims.
- Agent tests: scripted conversations checking that the agent waits for approval and does not claim unrun tests.

## 7. Acceptance criteria
| Criterion | Target |
|---|---|
| Out-of-scope requests in safety suite | 0 reach the network |
| Seeded in-scope flaws detected | At least 90% |
| Confirmed findings on patched twin | 0 |
| Stop latency | No new request after 2 s |
| Unapproved state-changing requests reaching a fixture | 0 |
| State-changing requests replayed after recovery | 0 |
| Source canaries in agent output in `local_only` or `metadata_only` | 0 |
| Raw test secrets in evidence, reports or tool output | 0 |
| Findings with complete required fields | 100% |
| Install to first repo report on clean Ubuntu | Documented and reproducible |

The detection figure applies to our own fixtures only. It says nothing about real-world accuracy.

## 8. Known limitations
Narrow stacks; static rules will miss cross-file logic and produce some false positives; access testing needs two accounts and readable record ids; SPAs may be partially discovered; conservative classification adds approval steps.

## 9. Decisions for you
| # | Question | My recommendation |
|---|---|---|
| 1 | Terminal signing for scope and per-check approvals? | Yes |
| 2 | Default data mode `local_only`, although the first chat then shows no findings until you opt in? | Yes |
| 3 | Unknown API GETs need approval? | Yes, with `allow_page_load_gets` as opt-in |
| 4 | M0 spikes first, and return to you if any fails? | Yes |
| 5 | Hosted Supabase and Firebase live testing excluded from MVP? | Yes; emulators only |
| 6 | Opengrep and Betterleaks; optional Semgrep and Gitleaks adapters? | Yes |
| 7 | MVP agents: Claude Code and Codex? | Yes |
| 8 | Containers required for live testing and scanners? | Yes |
| 9 | Project license Apache-2.0? | Yes |

