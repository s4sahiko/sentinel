# SENTINEL: Architecture

## 1. Overview
```mermaid
flowchart TB
  H[Developer] --> AG[AI agent]
  H -->|sign, resume, cancel, stop| CLI[sentinel CLI: holds signing key]
  AG -->|MCP over stdio| M[MCP adapter and data mode filter]
  M -->|local socket| D
  CLI -->|local socket| D
  subgraph D[sentineld engine: provider independent]
    O[Orchestrator] --> SM[Assessment state]
    O --> PL[Planner]
    O --> P[Policy: scope, side effects, approvals]
    O --> R[Runners]
    O --> V[Validators]
    O --> REP[Reporting]
  end
  R --> SB[Sandboxes without network]
  SB -->|per-job socket| EG[Egress proxy]
  EG -->|asks| P
  EG --> T[Authorized target]
  V --> E[(Evidence store)]
  O --> DB[(SQLite: state, journal, ledger)]
  O --> AU[(Hash-chained audit log)]
```
It remains one local daemon, one MCP process, one CLI and one proxy process on one machine. There is no distributed system.

The local socket does not by itself tell the CLI from another process of the same user. Operator-only actions are therefore protected by **signatures**, not by the channel. `stop` needs none, so anything local can stop a run; that fails safe.

## 2. Components
| Component | Module | Responsibility | Must not |
|---|---|---|---|
| MCP adapter | `adapters/mcp/` | Translate calls, apply data mode | Contain security logic |
| CLI | `cli/` | Sign scope and approvals, operate lifecycle | Take approval text from the agent |
| Orchestrator | `core/orchestrator.py` | Jobs, journal, recovery | Write state directly or send traffic |
| Assessment state | `core/assessment_state.py` | Only writer of lifecycle state | Allow unlisted transitions |
| Policy | `core/policy/` | Verify signatures, classify requests, decide | Accept overrides from an agent |
| Planner | `core/planner.py` | Rule-based test selection | Call an LLM |
| Runners | `integrations/`, `modules/` | One check or scanner adapter | Build shell strings |
| Egress | `core/egress/` | Enforce every decision on the wire | Be bypassable from a sandbox |
| Validators | `core/validation.py` | Re-run and classify | Upgrade without evidence |
| Evidence and audit | `core/evidence.py` | Redacted, hashed records | Store credentials |
| Privacy | `core/privacy/` | Redaction, output allowlists | Default to sharing |

## 3. Key decisions
**Engine daemon separate from the MCP process.** Agent clients start and kill MCP servers. Jobs, approvals and stop state must outlive that.

**Explicit handles.** The MCP 2026-07-28 revision is stateless, so calls carry `assessment_id` or `finding_id`. Long work returns a job and the agent polls status.

**One egress point.** Sandboxes have no network; their only exit is a per-job socket to the proxy (EGRESS_SECURITY_MODEL).

**Every request is classified.** See SECURITY_DESIGN section 5.

**Approval is a signature over one operation.** See APPROVAL_SECURITY_MODEL.

**No provider logic in the engine.** Provider differences live only in `adapters/`.

## 4. Assessment lifecycle
States: `awaiting_authorization`, `ready`, `running`, `awaiting_approval`, `paused`, `interrupted`, `completed`, `failed`, `stopped`, `cancelled`. The last four are terminal. Definitions, transitions, diagram and recovery rules are in ASSESSMENT_STATE_MACHINE, which is the single authority.

## 5. MCP and provider integration

### 5.1 Server
One MCP server (official Python SDK v2) exposing the 12 tools. It serves the 2026-07-28 revision and earlier ones, so discovery and capability negotiation follow the client's revision (`server/discover`, or the older `initialize` handshake). Nothing may depend on optional client features such as elicitation, and no client feature ever counts as approval. Tool discovery lists what exists; `sentinel_get_capabilities` says what is implemented here.

### 5.2 Local and remote
| | Local (MVP) | Remote (planned) |
|---|---|---|
| Transport | stdio | Streamable HTTP over TLS |
| Authentication | OS process boundary | OAuth 2.1 per the MCP authorization specification, per-user binding, Origin and Host checks, rate limits |
| Signing | CLI on the same machine | Still on the engine host; never through MCP |
| Release gate | MVP safety tests | Separate threat model and review |

### 5.3 Integration paths (documentation checked December 2026; none tested by us)
| Client | Path | Status |
|---|---|---|
| Claude Code | stdio MCP plus SKILL.md | MVP |
| Codex, including in the ChatGPT desktop app | stdio MCP | MVP |
| Other stdio MCP clients | stdio MCP | MVP, best effort |
| ChatGPT custom MCP server | OpenAI Secure MCP Tunnel, or a public HTTPS endpoint | Planned |
| OpenAI Responses API | MCP tool via tunnel or HTTPS, or function calling | Planned |
| Gemini API | Function calling, or remote MCP through the Interactions API | Planned |
| Antigravity CLI | MCP configuration | Planned |
| Claude API and other hosts | Function calling from the same schemas | Planned |

**ChatGPT specifics.** A tunnel client run next to SENTINEL can forward to a stdio server without a public listener. It needs a tunnel id, a runtime API key, Platform tunnel permissions and permission to add custom MCP servers in the workspace. It does not support public plugin distribution, which needs a public HTTPS endpoint. Requests have a 120-second deadline, which the job-and-poll design fits. Data reaches OpenAI, so the data mode applies. Plan eligibility must be rechecked when this is built.

**Function calling.** Provider APIs accept different JSON Schema subsets. Adapters may simplify a schema for a provider, and the engine revalidates every call against the original.

**Skills.** SKILL.md is guidance. Where a client has no skill support, the same text is offered as project instructions.

## 6. Data storage
```
~/.sentinel/
  config.yaml
  keys/                 operator key (passphrase encrypted) and public key
  tools.lock            pinned versions and digests
  state.db              SQLite: assessments, checks, findings, request journal, approval ledger
  audit.log             append-only, hash chained
  assessments/<id>/
    scope.yaml  scope.sig  plan.json  approvals/
    evidence/<sha256>.json
    reports/
```

## 7. Technology decisions
| Area | Choice | Reason | Alternative and why not now |
|---|---|---|---|
| Language | Python 3.12+ | Brief requirement, security ecosystem | Go: better binaries, slower to build here |
| MCP | Official Python SDK v2 (`mcp>=2,<3`) | Serves 2026-07-28 and earlier clients | Hand-written protocol: needless risk |
| Schemas | Pydantic v2, strict, extra fields forbidden | One source for validation and JSON Schema | dataclasses: no validation |
| State | SQLite | Local, no service | Postgres: unnecessary |
| Signatures | Ed25519 via `cryptography` | Small, well reviewed | HMAC: engine could forge approvals |
| Proxy | mitmproxy | Scriptable TLS-terminating proxy, MIT | Custom proxy: high-risk code |
| Browser | Playwright (Chromium), sandboxed | SPA discovery | Plain crawler misses SPA routes |
| Static analysis | Opengrep with our own rules | LGPL engine. Semgrep's maintained rules may not be redistributed | Semgrep CE as an optional user-installed adapter |
| Secrets | Betterleaks, Gitleaks adapter optional | Successor by the Gitleaks author | TruffleHog: live verification contacts third parties |
| Dependencies | OSV-Scanner | Focused and small | Trivy later, pinned by checksum, given its March 2026 release compromise |
| Web scanning | OWASP ZAP (post-MVP active scans) | Mature, automatable | Nuclei added later for templates |
| Isolation | Rootless Podman or Docker | Network and filesystem limits | Bare subprocess cannot enforce egress |
| Agent guidance | SKILL.md (Agent Skills format) | Portable instructions | Long system prompt per vendor |
| Reports | Jinja2, Markdown and JSON | Simple, diffable | PDF later |
| Deployment | Local, `pipx` or `uv tool` | No paid cloud | SaaS: out of scope |


## 8. Third-party tool architecture
No scanner is trusted. Output is parsed into typed records, capped in size, treated as untrusted text and enters as `potential`.

| Tool | When | Network | Specific controls |
|---|---|---|---|
| Opengrep (Semgrep-compatible) | MVP | None | Our rules only; staged copy without control files; `--disable-nosem`; explicit file list |
| Betterleaks (Gitleaks optional) | MVP | None | Live validation off; staged copy; `--ignore-gitleaks-allow`; empty ignore path |
| OSV-Scanner | MVP | None | Offline database (unverified); reads lock files; missing database is a failure |
| Playwright | MVP | Proxy | Downloads and service workers off; pinned browser build |
| OWASP ZAP | P1 | Proxy | Generated automation plan; add-on auto-update off; API not exposed; form submission classified by the proxy |
| Nuclei | P1 | Proxy | Allowlisted signed templates; code and headless templates off; external out-of-band service off; auto-update off |
| Trivy | P1 | None | Pinned digest at a version verified against its March 2026 advisory; offline database |
| OWASP Dependency-Check | P1, optional | None | Offline data fetched by the engine updater |
| Checkov | P1 | None | External modules and platform upload off; no custom checks from the repository |
| testssl.sh | P1 | Pinned byte relay | See EGRESS_SECURITY_MODEL section 6 |

Semgrep, Gitleaks, Trivy, Dependency-Check, testssl.sh and Checkov keep their roadmap places. License compatibility is rechecked at integration.

**Supply chain.** `tools.lock` records version, SHA-256 or image digest, source URL and publisher signature where one exists. The digest is verified before every run; mismatch gives `TOOL_INTEGRITY_FAILED`. A digest proves the bytes are the ones we chose, not that they are benign.

**Updates.** Only by an operator command or a SENTINEL release, never automatic. Releases under 14 days old are not adopted except for a reviewed security fix. Python dependencies are locked with hashes.

**Execution.** Fixed argument arrays, typed options from an allowlist, configuration generated by the engine, non-root, read-only filesystem, no host secrets or container socket, CPU, memory, process, time and output limits. A timeout or parse error marks the check `failed` (`SCANNER_FAILED`); it never counts as "no finding".

## 9. Project layout
The brief's layout is kept with a `src/sentinel/` package, `core/policy/`, `core/egress/`, `core/privacy/`, `cli/`, and `modules/` created only when implemented.

