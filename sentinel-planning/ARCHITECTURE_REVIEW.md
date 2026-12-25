# SENTINEL: Architecture Review (v0.2)

A self-review by the author of v0.1. It is not an independent security review.

## 1. Defects found in v0.1
| # | Defect | Severity | Fix |
|---|---|---|---|
| 1 | `Stopped` could return to `Running`; no paused, failed or cancelled states | High | New lifecycle |
| 2 | GET treated as read-only | High | Request classification; unknown is state-changing |
| 3 | Approvals had no record format or binding | High | Signed, single-use, hash-bound approvals |
| 4 | Private targets other than loopback or containers were blocked | High | Exact signed private addresses |
| 5 | Sandboxes "used the proxy" with no stated mechanism | High | No-network sandbox with per-job socket (unproven) |
| 6 | Source excerpts went to the agent by default | High | `local_only` default |
| 7 | Validate and retest returned results synchronously despite needing traffic and approval | Medium | Job and verification-assessment model |
| 8 | Schemas lacked mode-dependent requirements and limits | Medium | Schema 2.0 |
| 9 | Test credentials "encrypted" with no workable key for an unattended engine | Medium | Memory only |
| 10 | Method-override headers, WebSockets and scanner secret validation not considered | Medium | Rejected, blocked, disabled |

## 2. Control matrix
| Requirement | Owner | Validated by, and when | On failure | Test | Evidence |
|---|---|---|---|---|---|
| Authorization and scope | `core/policy` | Signature at receipt, job start and every request | `AUTHORIZATION_*`, `SCOPE_VIOLATION` | Forged, edited, expired scope | Scope hash, verdict |
| Side effects | `core/policy` | Planner at planning; proxy on each actual request | `SIDE_EFFECT_BLOCKED` | Fixture with writing GETs, method override | Class, rule matched |
| Approval binding | `core/policy/approvals` | On receipt and atomically before execution | `APPROVAL_INVALID`, nothing sent | Field mutation, replay, transfer, race | Record, ledger entry |
| Egress | `core/egress` | At connection time, per hop | Deny | Rebinding, redirects, encodings, canary | Method, origin, IP, verdict |
| Lifecycle | `core/assessment_state` | Every transition | `INVALID_STATE` | All state and trigger pairs | Transition record |
| Recovery | `core/orchestrator` | On start and on resume | Stays `paused` or `failed` | Kill between intent and outcome | Journal |
| Tool schemas | `schemas/` | Adapter and engine, every call | `INVALID_INPUT` | Negative cases | Code and tool name |
| Data privacy | `core/privacy` | Before every agent-bound response | `DATA_POLICY_DENIED` | Canary strings per mode | Tool, mode |
| Tool integrity | `integrations/` | Before every run | `TOOL_INTEGRITY_FAILED` | Altered binary | Digest, version |
| Evidence integrity | `core/evidence` | Hash on write and read | Assessment `failed` | Altered file, truncated log | Hash chain |

## 3. What was checked
| Check | Method | Result |
|---|---|---|
| Lifecycle: terminal states have no exits, all states reachable, all can end, only `ready` and `paused` lead to `running` | Script over the 27-transition list | Passed |
| Tool schemas accept the examples and reject malformed input | JSON Schema validator | 25 accepted, 48 rejected as expected |
| Tool names, stale terms, document references, code fences | Script over 12 documents, excluding this one and the changelog | No problems found |

**Not checked:** no implementation exists; Pydantic models are not written; Mermaid diagrams were not rendered; the sandbox, proxy and offline scanner designs have not been run; no agent client was connected; the classification rules have not been tried on real applications. A script check of names does not prove the documents agree in meaning.

## 4. Remaining risks and trade-offs
| Risk | Effect | Handling |
|---|---|---|
| Same-user agent with a shell | Can bypass or tamper with SENTINEL | Hardened mode; agent permissions; not fully solvable here |
| Proxy feasibility | Core isolation may need redesign | M0 spikes before anything else |
| Proxy or policy bug | Host network exposed to the flaw | Small code, hostile tests, outside review before 1.0 |
| Classification is heuristic | A side-effecting GET may pass when `allow_page_load_gets` is on or an operator misjudges it | Disposable data, off by default |
| Approval fatigue | Operators approve without reading | Group signing with each item shown; measure in MVP |
| `local_only` default | Weaker first impression of the chat experience | Explicit choice at signing |
| Partial live coverage | Blocked third parties, WebSockets and writes | Coverage matrix states it |
| Agent reads source itself | Privacy mode cannot prevent it | Stated plainly |
| Redaction misses | Leak in `source_assisted` | Opt-in only |
| Client and protocol change | Integration paths go stale | Recheck at each adapter milestone |

**Open questions:** how CI grants repeatable approvals safely; whether hosted Supabase or Firebase can be supported with a defensible ownership proof; whether OS keychain or hardware keys should replace the passphrase.

## 5. Readiness
| Criterion | Assessment |
|---|---|
| Internally consistent | Yes, as far as the checks in section 3 reach |
| Technically feasible | **Not yet established.** Five M0 spikes are open |
| Provider-independent | Engine yes by design; no integration tested |
| Safe by design | Main controls are defined and enforceable outside the AI, with the limits above |
| Suitable for implementation | **Ready for M0 only.** Later milestones depend on its results |
