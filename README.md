# SENTINEL

An intelligent, operator-governed local security testing engine and AI-agent skill. SENTINEL lets your AI coding agent fingerprint your website or repository, plan tailored non-destructive security checks, request your signed approval, run live checks through a strict `mitmproxy` egress proxy, and generate Markdown, JSON, HTML, or PDF reports via **12 MCP tools**.

> **Authorization rule:** Only test applications and repositories you own or have explicit written permission to test.

## Where SENTINEL Runs

- **Local machine or coding agent (Antigravity, Claude Code, Cursor, Windsurf, etc.):** Full support.
- **Browser-based cloud IDE (Codespaces, Gitpod, VS Code Web with a terminal):** Works via the integrated terminal (use `backend="none"` if the container blocks `unshare -rn`).
- **Pure browser chat UI (no terminal / no local MCP):** Not supported directly — SENTINEL runs locally via Python, `mitmproxy`, and your terminal.

---

## Step 1 — Install SENTINEL

**Requirements:** Linux (or a container with `backend="none"` for browser crawling) and Python **3.12+**.

```bash
git clone <your-repo-url>
cd sentinel

python3 -m venv .venv
source .venv/bin/activate

# 1. Install the engine, tests, and live proxy/browser dependencies
pip install -e ".[test,live]"

# 2. Install Playwright Chromium for live route discovery
playwright install chromium

# 3. Download & SHA-256 verify external repository scanners (opengrep, betterleaks, osv-scanner)
sentinel install --all

# 4. Verify everything is ready
sentinel doctor
```

---

## Step 2 — Create Your Operator Signing Key (One-Time Setup)

SENTINEL separates **who runs tests** (the AI agent) from **who authorizes them** (you). Before running any assessment, create your local Ed25519 signing keypair in `~/.sentinel/keys/`:

```bash
sentinel setup
```

You will be prompted to choose a passphrase (8+ characters). Keep this passphrase private — **the AI agent never sees your key or passphrase**.

---

## Step 3 — Use SENTINEL with Your AI Coding Agent (Step by Step)

### 3.1 Connect the MCP Server
Add SENTINEL to your coding agent's MCP configuration file (for example, Antigravity `mcp_config.json`, Claude Desktop `claude_desktop_config.json`, Cursor, or Windsurf), replacing `<path-to-sentinel>` with the folder where you cloned SENTINEL:

```json
{
  "mcpServers": {
    "sentinel": {
      "command": "<path-to-sentinel>/.venv/bin/python",
      "args": ["-m", "sentinel.adapters.mcp.server"]
    }
  }
}
```

### 3.2 Add the Agent Skill (`SKILL.md`)
Copy [SKILL.md](SKILL.md) into your coding agent's skills directory (or point your agent to it) so it knows the 4-phase workflow:
- Example: `~/.gemini/antigravity/skills/sentinel/SKILL.md` or `.claude/skills/sentinel/SKILL.md`

### 3.3 Run an Assessment with Your AI Agent
Once connected, just ask your AI agent to test your app or repo (for example: *"Use SENTINEL to check http://localhost:3000 and my repo at ./my-app"*). Here is what happens step by step:

1. **Agent initializes the assessment** (`sentinel_initialize_assessment`) and gives you a newly generated Assessment ID (e.g., `A-1a2b3c4d`) along with the exact command to run. You do **not** need to look up or invent this ID.
2. **You authorize the scope in your terminal:**
   ```bash
   sentinel approve A-1a2b3c4d
   ```
   - Choose what the AI agent is allowed to see (`data_mode`):
     - `[1] local_only` — Agent sees status/counts/report hashes only (findings are blocked).
     - `[2] metadata_only` — Agent sees stack profile, finding titles, severities, CWE/OWASP, and remediation (no file paths, routes, or code excerpts).
     - `[3] source_assisted` — Agent also sees crawled routes, file locations, and redacted evidence excerpts.
   - Confirm ownership/permission (`YES`) and enter your passphrase.
3. **Agent understands your target:**
   - **Live site** (`sentinel_discover_application`): Passively fingerprints your site (`site_type`, frameworks like Next.js/React/FastAPI/Django/Express, auth signals, API surfaces) and crawls routes.
   - **Repository** (`sentinel_audit_repository`): Runs static, secret, dependency, and Vibe Guard checks and fingerprints `repo_profile` (languages, frameworks, auth libraries, Supabase/Firebase).
4. **Agent plans tailored checks** (`sentinel_run_assessment` with `dry_run=true`):
   - `C-config-0`: `.env` / `.git/config` exposure & CORS credential reflection
   - `C-hsts-cache`: HSTS & `Cache-Control: no-store` posture
   - `C-api-docs`: Public `/openapi.json` & `/swagger.json` exposure
   - `C-graphql`: Read-only GraphQL introspection check
   - `C-auth-gate`: Defensive unauthenticated `GET` check on `/api/me`, `/api/profile`, `/api/account`, `/api/admin`
5. **You approve active checks (if prompted):**
   ```bash
   sentinel approve A-1a2b3c4d
   ```
6. **Agent executes & reports:** The agent runs `sentinel_run_assessment` (`dry_run=false`), explains findings (`sentinel_explain_finding`), retests passive fixes (`sentinel_retest_finding`), and generates a report (`sentinel_generate_report` in `markdown`, `json`, `html`, or `pdf`).

---

## Step 4 — Use SENTINEL Directly from the Terminal (CLI)

You can also manage and inspect assessments directly from your terminal:

```bash
# 1. Check installed external scanners
sentinel doctor

# 2. Install or update external scanners (opengrep, betterleaks, osv-scanner)
sentinel install --all

# 3. Sign an assessment scope or approve pending checks
sentinel approve <assessment_id>
# Optional time window:
sentinel approve <assessment_id> --not-before 2026-01-01T00:00:00Z --not-after 2026-01-02T00:00:00Z

# 4. Run a repository audit directly from the CLI
sentinel audit <assessment_id>

# 5. View current status, site/repo profile, and findings
sentinel show <assessment_id>

# 6. Emergency stop one assessment or all active assessments
sentinel stop <assessment_id>
sentinel stop --all
```

---

## Step 5 — Reports & Privacy Modes

Generated reports are saved under `~/.sentinel/assessments/<assessment_id>/reports/` (`0600` permissions) in four formats:
- `markdown` (`report.md`)
- `json` (`report.json`)
- `html` (`report.html`)
- `pdf` (`report.pdf`)

Every report includes an honest **Coverage Matrix** showing which categories were tested, where vulnerabilities were found, and which categories were `not tested`. SENTINEL never claims an application is "secure overall."

---

## Step 6 — Run the Test Suite

```bash
source .venv/bin/activate
pytest -v
```
