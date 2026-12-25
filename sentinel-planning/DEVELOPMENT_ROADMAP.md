# SENTINEL: Development Roadmap

No dates are given: team size and available time are unknown.

```mermaid
flowchart LR
  M0[M0 Spikes] --> M1[M1 Lifecycle]
  M1 --> M2[M2 Policy and signing]
  M2 --> M3[M3 Egress]
  M3 --> M4[M4 MCP, CLI, privacy]
  M4 --> M5[M5 Repo audit]
  M4 --> M6[M6 Discovery]
  M6 --> M7[M7 Access control]
  M5 --> M8[M8 MVP release]
  M7 --> M8
  M8 --> P1[P1 Core modules]
  P1 --> P2[P2 Planner]
  P2 --> P3[P3 Combined]
  M8 --> P4[P4 Fix verify]
  M8 --> P5[P5 CI gate]
  M8 --> P6[P6 More agents]
  P3 --> S[Stable 1.0]
  P4 --> S
  P5 --> S
  P6 --> S
```

| Stage | Brief milestone | Depends on | Completion criteria |
|---|---|---|---|
| M0 to M8 | 1, 2, part of 3, 4, 7, 9 | See MVP_PLAN | MVP acceptance table passes |
| P1 Core modules | 4 | M8 | Each of injection, XSS, CSRF, SSRF, upload, rate limit, API has validator, paired fixture and safety test. ZAP, Nuclei and other P1 tools under ARCHITECTURE section 8 |
| P2 Intelligent orchestration | 5 | P1 | Feature-based selection, confidence scoring, recovery tests |
| P3 Combined assessment | 6 | P2 | Fixture endpoints mapped to source, duplicates merged, unvalidated code issues not upgraded |
| P4 FIX VERIFY complete | 7 | M8 | All five retest outcomes covered by fixtures |
| P5 CI/CD | 8 | M8 | GitHub Action and GitLab template, pinned by SHA, policy thresholds, no secrets in logs |
| P6 More agents | 9 | M8 and remote security review | Authenticated HTTP mode; ChatGPT, Gemini or Antigravity, API adapters each smoke tested |
| Stable 1.0 | 10 | P3 to P6 | Independent security review, docs, signed release, SBOM |

**CI note:** pipelines have no human at a terminal. CI needs a separate signing key in the CI secret store, limited to ephemeral loopback targets and standing approvals for a fixed plan. Today's single-use approvals do not cover this. This gets its own design review in P5.

## Per-milestone routine
Read the approved design, implement, test, run safety tests, fix, document, update FEATURE_STATUS.md, report actual results and limitations. Any architectural change is raised for approval first.
