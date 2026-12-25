# SENTINEL: Data Privacy Model

Version 2. Owners: `core/privacy/` (filter), MCP adapter (applies it to every response).

## 1. The boundary SENTINEL can control
SENTINEL controls **what it sends**: its own MCP responses, network traffic and files. It does not control what an agent reads by itself. A coding agent opened in your repository can send source to its provider without SENTINEL being involved. For source that must not leave the machine, use the CLI alone or an agent running a local model, and check the agent's own settings.

The engine calls **no LLM**. All checks, validation and reports work without one.

## 2. Modes
| Mode | Default | What an agent receives | Implication |
|---|---|---|---|
| `local_only` | Yes | Ids, states, check counts, approval commands | No assessment content reaches the agent. Read results with `sentinel show` |
| `metadata_only` | Opt-in | Plus finding titles from our rule library, severity, status, CWE, OWASP, generic impact and remediation | Reveals which weaknesses exist, which is itself sensitive. No source, paths or routes |
| `source_assisted` | Explicit opt-in | Plus paths, line numbers, routes, redacted snippets and evidence excerpts | Proprietary code reaches the agent's provider. Redaction is best effort |

The operator chooses the mode when signing the scope. It is inside the signature, so an agent cannot raise it. Choosing `source_assisted` shows a list of what will be sent and needs a typed confirmation.

A per-client ceiling can lower it: `sentinel mcp --max-data-mode metadata_only`. The effective mode is the lower of the two. SENTINEL cannot verify which client or provider is on the other end, so provider profiles in configuration are labels and ceilings, not identity checks.

## 3. Data classes
| Data | local_only | metadata_only | source_assisted |
|---|---|---|---|
| Source snippets (redacted) | no | no | yes |
| File paths, routes, URLs | no | no | yes |
| Redacted request and response excerpts | no | no | yes |
| Finding metadata | no | yes | yes |
| Lifecycle and counts | yes | yes | yes |
| Secret values, credentials, cookies, keys | no | no | no |

Data the user or agent typed into a tool call (URL, repository path) has already reached the provider.

## 4. Data flow
```mermaid
flowchart LR
  SRC[Repository] --> SC[Sandboxed scanners]
  TG[Target] --> EN[Engine]
  SC --> RD[Redaction]
  EN --> RD
  RD --> ST[(Local store)]
  ST --> FL{Data mode filter}
  FL -->|allowed fields only| AG[Agent and its AI provider]
  ST --> CLI[CLI and local reports]
```
The filter is an allowlist per tool and field, applied to outputs built from typed models. Error messages are fixed templates.

## 5. Redaction
Applied before storage, and again before output: authorization and cookie headers, tokens, private keys, connection strings, known secret formats and high-entropy strings. A found secret is stored as type, location and keyed fingerprint only. Redaction can miss things, especially personal data and unusual formats, which is why it is not the control that permits sending source.

## 6. Storage, logs, retention
| Item | Protection | Default retention |
|---|---|---|
| Evidence, findings, reports, snippets | Directory mode 0700, files 0600 | 30 days |
| Test credentials | Held in engine memory only; re-supplied after restart | Until the assessment ends |
| Audit log | Ids, reason codes, verdicts, addresses, redacted paths; no bodies or source | 365 days |
| Diagnostic logs | Ids and error codes only | 14 days |

Application-level encryption of evidence is not in the MVP: an unattended engine would need the key on the same disk, adding little. Use full-disk encryption. `sentinel purge <id>` deletes files and rows; secure erasure on SSDs, snapshots or backups is not guaranteed. No telemetry or crash upload.

## 7. External services
Dependency lookup runs against a downloaded offline database (to be confirmed in M0), so package names are not sent during scans. Secret verification against providers is disabled.

## 8. Reports
Reports contain source and routes regardless of data mode, because they are for you. An agent with file access can read them. Over MCP the path is returned only in `source_assisted`.

## 9. Failure and tests
A disallowed request returns `DATA_POLICY_DENIED` and records the tool and mode. Tests seed unique canary strings in source, secrets, paths and responses, then search every tool output (per mode), log and report for them.
