# SENTINEL: Assessment State Machine

Version 2. Owner: `core/assessment_state.py`, the only code allowed to write `state`. The table and diagram below are generated from one transition list.

## 1. States
| State | Meaning |
|---|---|
| `awaiting_authorization` | Created. No signed scope. No traffic or file reading. |
| `ready` | Authorization signed, no job active. |
| `running` | A job is executing. The only state in which checks run. |
| `awaiting_approval` | Nothing further can run without a per-check approval. |
| `paused` | Deliberately suspended at a safe boundary. Resumable by the operator while authorization and scope are valid. |
| `interrupted` | The engine lost the running job (crash, restart, power loss). Nothing runs until recovery. |
| `completed` | Terminal. Every planned check is done, failed, skipped or indeterminate, or the operator finished it. |
| `failed` | Terminal. An unrecoverable engine or integrity error. A single failed check does not fail the assessment. |
| `stopped` | Terminal. Emergency stop. |
| `cancelled` | Terminal. The operator deliberately abandoned it while no job was running. |

`phase` (`none`, `discovery`, `audit`, `testing`, `validation`, `reporting`) describes what work is being done. It is not a state and grants nothing.

## 2. Diagram
```mermaid
stateDiagram-v2
  [*] --> awaiting_authorization
  awaiting_authorization --> ready: scope signed; ownership proof passes
  awaiting_authorization --> cancelled: cancel
  ready --> running: start job; authorization valid
  ready --> awaiting_approval: only approval-bound checks remain
  ready --> completed: finish
  ready --> cancelled: cancel
  running --> ready: discovery or job ends with runnable work left
  running --> awaiting_approval: remaining checks need approval
  running --> completed: no unfinished checks
  running --> paused: pause, circuit breaker, budget exhausted, authorization expiry
  running --> interrupted: job lease lost, detected on restart
  running --> failed: unrecoverable error
  awaiting_approval --> ready: approval signed
  awaiting_approval --> completed: finish; unapproved checks skipped
  awaiting_approval --> cancelled: cancel
  paused --> running: resume; all revalidation passes
  paused --> completed: finish; remaining checks skipped
  paused --> cancelled: cancel
  interrupted --> paused: reconciliation succeeds
  interrupted --> failed: state or evidence integrity check fails
  interrupted --> cancelled: cancel
  state "any non-terminal state" as any
  any --> stopped: emergency stop
  completed --> [*]
  failed --> [*]
  stopped --> [*]
  cancelled --> [*]
```

## 3. Permitted transitions
Anything not listed is rejected with `INVALID_STATE`.

| From | To | Who | Trigger or condition |
|---|---|---|---|
| `awaiting_authorization` | `ready` | operator | scope signed; ownership proof passes |
| `awaiting_authorization` | `cancelled` | operator | cancel |
| `ready` | `running` | agent or operator | start job; authorization valid |
| `ready` | `awaiting_approval` | engine | only approval-bound checks remain |
| `ready` | `completed` | operator | finish |
| `ready` | `cancelled` | operator | cancel |
| `running` | `ready` | engine | discovery or job ends with runnable work left |
| `running` | `awaiting_approval` | engine | remaining checks need approval |
| `running` | `completed` | engine | no unfinished checks |
| `running` | `paused` | operator or engine | pause, circuit breaker, budget exhausted, authorization expiry |
| `running` | `interrupted` | engine | job lease lost, detected on restart |
| `running` | `failed` | engine | unrecoverable error |
| `awaiting_approval` | `ready` | operator | approval signed |
| `awaiting_approval` | `completed` | operator | finish; unapproved checks skipped |
| `awaiting_approval` | `cancelled` | operator | cancel |
| `paused` | `running` | operator | resume; all revalidation passes |
| `paused` | `completed` | operator | finish; remaining checks skipped |
| `paused` | `cancelled` | operator | cancel |
| `interrupted` | `paused` | engine | reconciliation succeeds |
| `interrupted` | `failed` | engine | state or evidence integrity check fails |
| `interrupted` | `cancelled` | operator | cancel |
| `awaiting_authorization` | `stopped` | agent or operator | emergency stop |
| `ready` | `stopped` | agent or operator | emergency stop |
| `running` | `stopped` | agent or operator | emergency stop |
| `awaiting_approval` | `stopped` | agent or operator | emergency stop |
| `paused` | `stopped` | agent or operator | emergency stop |
| `interrupted` | `stopped` | agent or operator | emergency stop |

## 4. Rules
- Terminal states have no exits. Retest or validation of a finding in a terminal assessment creates a new `verification` assessment with `parent_id`, which needs its own signature.
- Transitions are compare-and-swap in one SQLite transaction with the audit entry. If `stop` races with anything, `stop` wins because later transitions find a terminal state.
- `stop` on a terminal assessment changes nothing and reports the current state.
- Authorization expiry is not a state. An expired assessment cannot start or resume; it can be finished (partial), cancelled or stopped. There is no renewal: start a new assessment.
- Budgets are fixed by the signed scope. A paused assessment with no budget left cannot resume.

## 5. Resume revalidation
`resume` is an operator CLI action that needs the passphrase. All of these must pass, otherwise the assessment stays `paused`:

1. Scope signature valid, unexpired, hash unchanged.
2. Ownership proof rechecked for non-loopback targets; DNS answers match the signed private addresses.
3. Test credentials supplied again (they are held only in memory) and login verified under an approval.
4. Each pending approval: signature, expiry, plan hash, account reference, unused.
5. Remaining request budget greater than zero, computed from the journal.
6. Tool digests still match `tools.lock`.

## 6. Recovery and replay
Before sending any request the engine durably writes an **intent** record (check, class, budget unit). It writes an **outcome** afterwards.

| Journal state after a crash | Class | Action |
|---|---|---|
| No intent | any | May run |
| Outcome recorded | any | Never repeated |
| Intent, no outcome | `passive_observation`, `read_only_verification` | May be sent again as a new, newly counted request |
| Intent, no outcome | `controlled_state_change` | **Never replayed.** Check marked `indeterminate`; a new assessment and approval are needed |

The budget unit is spent as soon as the intent is written. A consumed approval stays consumed. The `read_only_verification` label rests on an operator assertion, so re-sending carries that residual risk.

## 7. Audit record per transition
Sequence number, assessment id, from, to, actor (`agent`, `engine`, or operator key fingerprint), reason code, UTC time, previous entry hash. No URLs, bodies or credentials.

## 8. Tests
Exhaustive test of every (state, trigger) pair against the table; property test that no sequence leaves a terminal state; fault injection that kills the engine between intent and outcome; expiry during run and before resume; concurrent stop and resume.
