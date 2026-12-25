# SENTINEL: Product Specification

Stage 1 planning document, v0.2, 24 December 2026. **Status: awaiting approval. No implementation code exists.**

## 1. What SENTINEL is
SENTINEL is a local security testing engine that AI agents operate through a small set of typed tools. The developer talks to their agent; the agent plans and explains; SENTINEL authorizes, executes, records and judges.

The division of labour is the core design rule:

| Concern | Owner |
|---|---|
| Understanding intent, explaining, suggesting fixes | AI agent |
| Deciding whether a request is allowed | SENTINEL policy engine |
| Sending requests and running scanners | SENTINEL engine |
| Deciding whether a finding is Confirmed | SENTINEL validators |
| Granting authorization and approvals | The human, by signature, outside the agent |
| Choosing what data an agent may see | The human, inside the signed scope |

## 2. Problem
AI-assisted developers ship working applications quickly, often without checking authorization, database rules or secret handling. Existing tools each cover part of this, need security knowledge to configure, and report alerts that a developer cannot judge.

## 3. Users
| Persona | Needs | What SENTINEL gives them |
|---|---|---|
| AI-assisted developer (primary for MVP) | Catch mistakes before deploy | Plain-language findings, exact file and line, fix |
| Full-stack developer | Whole-application view | Repo and runtime assessment, later correlated |
| Learner | Understand why | Explanation levels, safe local lab |
| Security professional | Repeatable evidence | CWE, OWASP, CVSS 4.0, request and response records |

Explanation level changes wording only. Findings, severity and status stay identical.

## 4. Core capabilities
1. Repository audit (static analysis, secrets, dependencies, VIBE GUARD).
2. Live assessment of authorized targets (discovery, configuration, access control).
3. Combined assessment correlating the two (post-MVP).
4. FIX VERIFY retesting.
5. Reports with an honest coverage matrix.
6. CI security gate (post-MVP).
7. Full CLI use with no LLM at all.

## 5. Difference from traditional scanners
- **Evidence gates status.** A scanner alert starts as Potential. Only a deterministic validator can make it Confirmed.
- **Access control is a first-class test.** With two test accounts and synthetic records, SENTINEL checks whether one can read the other's data, which generic scanners usually cannot infer.
- **Coverage is explicit.** Every category is marked finding, no finding, partial, not tested or not applicable.
- **Built to be driven by an agent** that may be wrong or manipulated, so the engine does not trust it.

## 6. Non-goals
No denial-of-service or stress testing, destructive operations, credential theft, persistence, internal network scanning, real payment transactions or automatic code changes. SENTINEL never states that an application is secure.

## 7. Honest limits of the concept
- Insecure design (A06) and logging and alerting failures (A09) cannot be assessed fully by automation. They are reported as partial or not tested, with a review checklist.
- Business logic testing needs the developer to describe intended behaviour.
- By default no assessment content is returned to an agent (`local_only`). Sending paths or source requires the operator's opt-in. SENTINEL cannot control what a coding agent reads by itself; see DATA_PRIVACY_MODEL.
- The HTTP method does not show whether a request is safe. Unknown endpoints are treated as state-changing, so automated coverage is narrower until the operator approves checks.
- "Support all stacks" is a roadmap goal. The MVP supports a narrow set well.
