---
name: sentinel
description: Intelligent, operator-governed local security testing engine for AI agents. Understands the target's site type, tech stack, auth mechanisms, and API surface first, then plans and executes tailored non-destructive security checks through a strict egress proxy via 12 MCP tools.
---

# SENTINEL — Intelligent Security Assessment Skill

Use SENTINEL when the user asks you to audit a repository or test a local/staging/production web application or API. Every live request is routed through a strict egress proxy (`JobProxy`) and every scope/active check requires explicit human operator signing.

**Core rule:** Always pass `"schema_version": "2.0"` in every MCP tool call. Never fabricate findings, never bypass operator approval, and never claim an application is "secure overall."

## MCP Server Entrypoint

Run SENTINEL over stdio JSON-RPC 2.0:
```bash
python -m sentinel.adapters.mcp.server
```

---

## 4-Phase Intelligent Assessment Workflow

### Phase 1 — Initialize & Authorize Scope
1. Call `sentinel_get_capabilities` to verify which features (`repository_audit`, `live`, `combined`) are available.
2. Call `sentinel_initialize_assessment` with:
   - `mode: "repository_audit"` (`repository_path`)
   - `mode: "live"` (`target_url`, `environment`: `"local" | "staging" | "production"`, `profile`: `"passive_only" | "safe_active" | "dry_run"`)
   - `mode: "combined"` (both `repository_path` and live target fields — lets you run `sentinel_audit_repository` first, then `sentinel_discover_application` and `sentinel_run_assessment` on the same assessment)
3. **Stop and ask the operator** to authorize the scope by running the returned command:
   ```bash
   sentinel approve <assessment_id>
   ```
   Wait until the operator confirms before proceeding.

### Phase 2 — Understand the Target (Site Fingerprinting & Profiling)
Before planning active tests, identify **what kind of site or application** is being tested:
- **For live targets:** Call `sentinel_discover_application(assessment_id)`.
  - Performs passive observation on `/` through the egress proxy.
  - Returns `site_profile`:
    - `site_type`: `"spa"`, `"ssr_web_app"`, `"rest_api"`, `"graphql_api"`, `"hybrid_web_api"`, or `"web_app"`
    - `frameworks`: e.g. `["Next.js", "React"]`, `["FastAPI"]`, `["Express"]`, `["Django"]`, `["Supabase"]`, `["Firebase"]`
    - `auth_signals`: e.g. `["session_cookie", "jwt_bearer", "login_flow"]`
    - `api_surfaces`: e.g. `["rest_json", "openapi", "graphql", "api_endpoints"]`
    - `recommended_categories`: tailored categories to test next
  - When `data_mode == "source_assisted"`, `sentinel_get_assessment_status` also includes the crawled `inventory` (routes and forms).
- **For repositories:** Call `sentinel_audit_repository(assessment_id)` (optionally filtering `checks: ["static", "secrets", "dependencies", "vibe_guard"]`). Returns `repo_profile` (`languages`, `frameworks`, `auth_libraries`, `baas`). If external scanners are missing, the operator can run `sentinel install --all`.

### Phase 3 — Tailored Test Planning & Execution
1. Call `sentinel_run_assessment(assessment_id, dry_run=true)` (optionally passing `categories` from `site_profile.recommended_categories`).
   - SENTINEL automatically tailors the plan to the discovered `site_profile`:
     - `C-config-0`: Exposed `.env` / `.git/config` and CORS credential reflection (`read_only_verification`)
     - `C-hsts-cache`: HSTS and `Cache-Control: no-store` checks for SPAs / SSR / web apps (`passive_observation`, no extra approval needed)
     - `C-api-docs`: Public `/openapi.json` and `/swagger.json` exposure checks when API surfaces or FastAPI/REST/GraphQL are detected (`read_only_verification`)
     - `C-graphql`: Read-only GraphQL introspection check when `graphql` is detected (`read_only_verification`)
     - `C-auth-gate`: Defensive read-only authentication-gate verification on discovered `/api/me`, `/api/profile`, `/api/account`, `/api/admin` routes (checks for unauthenticated `200 OK` JSON without payloads, `read_only_verification`)
2. If any planned check has `approval_status: "required"`, **ask the operator** to run `sentinel approve <assessment_id>` to sign the check approvals.
3. Once approved, call `sentinel_run_assessment(assessment_id, dry_run=false)` to execute the checks through the egress proxy.

### Phase 4 — Triage, Explain & Report
1. Call `sentinel_get_findings(assessment_id)` (supports `status`, `min_severity`, `cursor`, `limit`).
2. Call `sentinel_explain_finding(finding_id)` for severity, CWE, OWASP 2025 category, impact, and remediation.
3. Call `sentinel_generate_report(assessment_id, format="markdown" | "json" | "html" | "pdf")` to produce the final report with an honest coverage matrix.

---

## Privacy (`data_mode`) & Safety Rules
- **`local_only`**: Agent may only check `sentinel_get_assessment_status` and `sentinel_generate_report` (hashes/IDs only). `sentinel_get_findings` and `sentinel_explain_finding` return `DATA_POLICY_DENIED`.
- **`metadata_only`**: Agent may read `site_profile`, finding titles/severities/statuses, and CWE/remediation metadata (no file paths, routes, or code excerpts).
- **`source_assisted`**: Agent may also read crawled `inventory`, finding `location`, and redacted `evidence_excerpts`.
- **Emergency Stop**: Call `sentinel_stop_assessment` with `target: {"kind": "assessment", "assessment_id": ...}` or `{"kind": "all"}` if unexpected behavior or a safety concern occurs.

