# SENTINEL: Security Design

## 1. Threat model
| Threat | Control |
|---|---|
| Testing someone else's system | Ownership proof for non-loopback targets |
| Confused or manipulated agent authorizing itself | No signing tool; passphrase-held key |
| Approval reused or stretched | Signature bound to one operation, single use |
| Harmful side effect, including through GET | Request classification; unknown treated as state-changing |
| Prompt injection from target or repository | Planner ignores their instructions; output filtered, marked untrusted, length-capped |
| Scanner leaving scope, SSRF pivot, DNS rebinding | No-network sandboxes; proxy checks at connection time |
| Malicious repository | Read-only mount, no network, its code and scanner configs never used |
| Compromised scanner | Verified digests, no secrets, no network of its own |
| Source or secrets reaching an AI provider | `local_only` default, allowlist filter, redaction |
| Crash causing repeated writes | Intent journal; no replay |

## 2. Authorization
A "yes" typed into chat is relayed by the agent and can be invented, so it is not authorization.

1. The agent creates only a draft.
2. The operator reviews it in a terminal, chooses the data mode and signs.
3. Non-loopback targets also prove control by file or DNS token.
4. The signature covers the whole scope. A signed scope is immutable.
5. Scope expires (default 24 hours, at most 7 days).
6. Individual operations need further signatures (APPROVAL_SECURITY_MODEL).

**Limit:** an agent running as the same OS user with unrestricted shell access could tamper with SENTINEL or capture the passphrase. Hardened mode runs the engine under a separate user. Ownership tokens show control of a host, not legal permission for everything behind it.

## 3. Scope file
```yaml
schema_version: "2.0"
assessment_id: A-7f3k
mode: live
repository_path: null
targets:
  - origin: http://localhost:3000
    addresses: ["127.0.0.1"]
    address_class: loopback
environment: local            # local | staging | production
profile: safe_active
limits: {rps: 5, concurrency: 2, total_requests: 2000, timeout_s: 10}
not_before: 2026-12-24T09:00:00Z
not_after: 2026-12-25T09:00:00Z
excluded_paths: [/logout, /api/payments/*]
allow_page_load_gets: false
data_mode: local_only
account_refs: []
```
The schema is in TOOL_SCHEMAS. Unknown or missing fields are rejected. Exclusions win. Writes are never permitted by the scope alone.

## 4. Destinations
Public, explicitly listed private (including LAN and staging) and loopback targets are supported. Metadata and link-local destinations are never allowed. Rules are in EGRESS_SECURITY_MODEL.

## 5. Side-effect policy and profiles

### 5.1 Classes
| Class | Meaning | Authority needed |
|---|---|---|
| `passive_observation` | Loading pages and static files as a visitor | Signed scope |
| `read_only_verification` | A check believed to change nothing | Signed scope; plus approval if authenticated, two-account or `production` |
| `controlled_state_change` | May change state, or behaviour unknown | Approval, synthetic data, test account. Disabled in `production` |
| `potentially_destructive` | Could delete, pay, transfer, message or alter accounts | Never executed |
| `prohibited` | Denial of service, excluded or out-of-scope actions, real payments | Never executed |

### 5.2 Classification (first match wins)
1. Out of scope, excluded path or category, forbidden technique: `prohibited`.
2. `DELETE`, or destructive signals in path, parameters or body (delete, remove, purge, reset, transfer, pay, checkout, refund, send, invite, revoke, cancel and similar): `potentially_destructive`.
3. `POST`, `PUT`, `PATCH`: `controlled_state_change`. The operator may mark a specific one read-only (for example a search) when approving.
4. An operator-reviewed endpoint in the signed plan: the class recorded there.
5. During discovery, a `GET` or `HEAD` for a document or static file with no action-like parameters: `passive_observation`.
6. **Everything else: `controlled_state_change`.** This includes unknown API `GET` calls.

Inputs considered: method, path, query and body, the workflow (login, checkout, settings), whether a session is attached, which account, the environment and any approval. A declaration can never lower class 1 or 2.

In `production`, passive discovery covers only the entry page, static files and routes the operator listed when approving.

`allow_page_load_gets` (local or staging, off by default) lets the app's own page-load `GET`s through as passive. Without it, many single-page apps will be only partly discovered.

### 5.3 Enforcement
The planner attaches a class to each operation, and the proxy **reclassifies the actual request** and applies the stricter result. It forwards only what the job's ticket allows. Browser-initiated requests get the same treatment; blocked ones are recorded as observed and not sent. WebSockets are blocked in the MVP. The agent supplies no URL, method, body or class.

### 5.4 Limit of classification
No inspection can prove a server has no side effects. A `GET` with a harmless-looking name can still write, and an operator can be wrong when marking an endpoint read-only. Test against disposable data, and prefer local or staging.

### 5.5 Profiles
| Profile | Allows |
|---|---|
| `dry_run` | Plan only, no traffic |
| `passive_only` (default) | `passive_observation` |
| `safe_active` | Also `read_only_verification` and approved `controlled_state_change` |
| `custom` | A narrower subset of `safe_active` |

Hard ceilings in code: 20 req/s, 4 concurrent, 10,000 requests.

## 6. Approval requirements
As in the table in 5.1. This includes login. Later modules (stored XSS, upload, rate-limit probing, SSRF callbacks) are `controlled_state_change`. Downloading tools needs a CLI confirmation.

## 7. Stop, pause and breaker
`sentinel stop` or `sentinel_stop_assessment` moves the assessment to `stopped` (final). The proxy refuses further requests, closes connections and sandboxes are killed. Target: no new request forwarded after 2 seconds. Requests already on the wire cannot be recalled.

The breaker moves it to `paused` on 20% 5xx over the last 50 requests or a threefold median latency rise. Only the operator resumes.

## 8. Tool execution
As in ARCHITECTURE section 8. The engine exposes no "run command" tool.

## 9. Data protection
DATA_PRIVACY_MODEL is the authority. In short: default `local_only`, credentials held in memory only, redaction before storage and output, 30-day evidence retention, `sentinel purge`.

## 10. Evidence integrity and validation
Each evidence file is named by its SHA-256 and referenced from a hash-chained audit log. Signatures anchor the chain. This exposes many kinds of tampering but not all (see APPROVAL_SECURITY_MODEL section 7).

| To reach | Requirement |
|---|---|
| confirmed | Deterministic validator reproduces it twice, with a negative control, within the approved budget |
| likely | One strong observation, or code proof without runtime access |
| potential | Scanner or pattern match |

For access control, the negative control is: user A can read A's record, an anonymous request cannot, and user B can. A public record therefore is not reported as IDOR.

The agent cannot set any status. A developer can mark a false positive through the CLI with a reason, which the report records.

## 11. Severity
CVSS 4.0 with the vector recorded, assigned only to confirmed and likely findings. Others get a qualitative rating labelled as provisional.

## 12. Audit logging
Recorded: state transitions, signatures and verification results, every proxy decision, tool runs with digests, data-mode denials, purges. Never recorded: bodies, source, credentials, query values.
