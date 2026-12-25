# SENTINEL: Approval Security Model

Version 2. Owner: `core/policy/approvals.py` (verify) and the CLI (sign).

## 1. Two signatures
| Object | Grants | Signed when |
|---|---|---|
| Scope | Targets, addresses, limits, window, profile, data mode | Once, before anything runs |
| Check approval | One specific operation within that scope | For every `controlled_state_change` check, and every authenticated, two-account or production `read_only_verification` check |

`potentially_destructive` and `prohibited` operations cannot be approved.

## 2. Workflow
```mermaid
sequenceDiagram
  participant A as Agent
  participant E as Engine
  participant O as Operator CLI
  participant L as Ledger
  A->>E: run_assessment
  E->>E: freeze plan, compute plan_hash
  E-->>A: APPROVAL needed, command only
  O->>E: fetch pending payloads
  O->>O: render from payload, escape target text
  O->>O: passphrase unlocks key, sign each record
  O->>E: signed records
  E->>E: verify signature, expiry, scope_hash, plan_hash
  A->>E: run_assessment
  E->>L: atomically consume and reserve budget
  L-->>E: ok or already used
  E->>E: proxy gets a ticket for exactly this operation
```
One passphrase entry may sign several records, each shown and each separately bound.

## 3. Approval record
| Field | Content |
|---|---|
| `approval_id` | Random 128-bit identifier, also the replay nonce |
| `installation_id` | Stops reuse on another install |
| `assessment_id` | Stops transfer between assessments |
| `target` | Origin and signed addresses |
| `operation` | Check id and `check_hash`: method, path template, parameter and body template, redirect rule |
| `http_method` | Explicit, no wildcard |
| `category` | Test category |
| `account_refs` | Account references with credential version, and the synthetic record ids allowed |
| `max_requests` | Budget for this approval |
| `side_effect` | Highest permitted class |
| `scope_hash`, `plan_hash` | SHA-256 of canonical scope and plan |
| `issued_at`, `expires_at` | Default lifetime 1 hour, never beyond scope expiry |
| `approver` | Operator key fingerprint. No name or email |
| `previous_audit_hash` | Anchors the audit chain at signing time |

## 4. Cryptography
- Ed25519, using the `cryptography` library. No custom primitives.
- Signed bytes: a domain tag (`sentinel.approval.v2` or `sentinel.scope.v2`) followed by RFC 8785 canonical JSON.
- The private key is encrypted at rest with a key derived from the passphrase (scrypt) and is decrypted only inside the CLI process. The engine holds the public key.
- Verification happens when the record is received and again immediately before execution.

## 5. Invalidation and replay
| Event | Effect |
|---|---|
| Any scope change | New `scope_hash`; all approvals invalid |
| Any plan change, including side-effect class | New `plan_hash`; all approvals of the old plan invalid |
| Credential replaced | Account version differs; invalid |
| Expired | Invalid; a new one must be signed |
| Already consumed | Rejected. Consumption is a unique-key insert in the same transaction as the budget reservation |
| Clock moved backwards past the last recorded time | Engine refuses all approvals until the operator resolves it |

Each approval covers one execution of one check, up to `max_requests`. Crashes do not give it back.

## 6. Key management
| Topic | Design |
|---|---|
| Creation | `sentinel setup`; passphrase required |
| Pinning | Public key fingerprint recorded at setup; hardened mode keeps it in a root-owned file |
| Rotation | `sentinel keys rotate`; invalidates unexpired scopes and approvals |
| Lost passphrase | No recovery; create a new key |
| CI | A separate key, trusted only by a CI configuration, limited to ephemeral loopback targets (designed in the CI milestone) |

## 7. What this does and does not guarantee
**Does:** an executed operation matches a record signed with the operator's key, for this assessment, plan and scope, unexpired and unused.

**Does not:**
- Prove a human read it, or that the signer was a human. An agent that has both a terminal and the passphrase can sign.
- Resist a process running as the same OS user that replaces the public key, edits engine code or restores an old database (which would revive a consumed approval).
- Provide non-repudiation in any legal sense.
- Make the audit log immutable. The hash chain, anchored by signatures, exposes edits before the last anchor. Truncation after it can go unnoticed.

Hardened mode (engine under a separate user, pinned key) removes most same-user attacks. Never type the passphrase into an agent chat.

## 8. Failure and tests
Failure returns `APPROVAL_INVALID`, sends nothing, and records the reason. Tests: flip each field in turn; reuse; cross-assessment and cross-install transfer; expiry boundary; concurrent consumption; rotated key; terminal escape sequences in target-derived fields.
