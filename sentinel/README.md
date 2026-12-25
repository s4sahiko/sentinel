# SENTINEL

An intelligent, operator-governed local security testing engine and AI-agent skill. SENTINEL lets an AI coding agent fingerprint your site or repository, plan tailored non-destructive security checks, request human-signed approval, execute live checks through a strict `mitmproxy` egress proxy, and generate Markdown, JSON, HTML, or PDF reports via **12 MCP tools**.

> **Authorization rule:** Only test applications and repositories you own or have explicit written permission to test.

---

## 1. Installation

Requires **Linux** (network namespaces for sandboxing; `backend="none"` is available for containers without `unshare -rn`) and **Python 3.12+**.

```bash
cd /home/ausu/Desktop/sentinal/sentinel
python3 -m venv .venv
. .venv/bin/activate

# Install core engine, tests, and live proxy/browser dependencies
pip install -e ".[test,live]"

# Install Playwright Chromium for live route discovery
playwright install chromium

# Download & SHA-256 verify external repository scanners (opengrep, betterleaks, osv-scanner)
sentinel install --all

# Verify installation
sentinel doctor
```

---

## 2. Terminal / Operator CLI Usage

The `sentinel` CLI is the **operator-only** control plane. The AI agent never has access to your signing key or passphrase.

### First-time setup
Create your Ed25519 operator keypair (encrypted with scrypt + AES-GCM in `~/.sentinel/keys/`):
```bash
sentinel setup
```

### Day-to-day commands
| Command | Purpose |
|---|---|
| `sentinel setup` | Create your operator signing keypair |
| `sentinel doctor` | Check whether `opengrep`, `betterleaks`, and `osv-scanner` are installed |
| `sentinel install <tool \| --all>` | Download and SHA-256 verify external repository scanners |
| `sentinel approve <assessment_id>` | Review scope, choose `data_mode`, and sign scope or pending check approvals |
| `sentinel show <assessment_id>` | View assessment status, site/repo profile, and findings |
| `sentinel audit <assessment_id>` | Run repository audit directly from the terminal |
| `sentinel stop [<assessment_id> \| --all]` | Immediately stop one or all running assessments |

### Choosing `data_mode` during `sentinel approve`
1. `local_only` — Agent sees status/counts/report hashes only; findings and explanations are blocked (`DATA_POLICY_DENIED`).
2. `metadata_only` — Agent sees `site_profile`, `repo_profile`, finding titles, severities, CWE/OWASP, and remediation (no file paths, routes, or code excerpts).
3. `source_assisted` — Agent also sees crawled route `inventory`, file locations, and redacted evidence excerpts.

---

## 3. Connecting SENTINEL to Your Coding Agent (MCP + Skill)

SENTINEL exposes a **JSON-RPC 2.0 MCP stdio server**:
```bash
/home/ausu/Desktop/sentinal/sentinel/.venv/bin/python -m sentinel.adapters.mcp.server
```

### Add to MCP Config (Antigravity, Claude Desktop, Cursor, Windsurf, etc.)
Add this entry to your MCP client's `mcp_config.json` / `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "sentinel": {
      "command": "/home/ausu/Desktop/sentinal/sentinel/.venv/bin/python",
      "args": ["-m", "sentinel.adapters.mcp.server"]
    }
  }
}
```

### Load the Agent Skill (`SKILL.md`)
Point your coding agent at [SKILL.md](SKILL.md) (or copy `SKILL.md` into your agent's skills directory, e.g. `~/.gemini/antigravity/skills/sentinel/SKILL.md` or `.claude/skills/sentinel/SKILL.md`).

---

## 4. How the 4-Phase Intelligent Workflow Works

1. **Initialize & Authorize:** The agent calls `sentinel_initialize_assessment` (`repository_audit`, `live`, or `combined`) and asks you to run `sentinel approve <assessment_id>` in your terminal.
2. **Understand the Target:**
   - Live targets (`sentinel_discover_application`) passively fingerprint `GET /` (detecting `site_type`, frameworks like Next.js/React/FastAPI/Django/Express, `auth_signals`, and `api_surfaces`) and crawl routes with Playwright when available.
   - Repositories (`sentinel_audit_repository`) run static/secret/dependency/Vibe Guard checks and fingerprint `repo_profile` (`languages`, `frameworks`, `auth_libraries`, `baas`).
3. **Tailored Plan & Approval:** The agent calls `sentinel_run_assessment(dry_run=true)` to generate checks matched to your stack:
   - `C-config-0`: `.env` / `.git/config` exposure & CORS credential reflection
   - `C-hsts-cache`: HSTS & `Cache-Control: no-store` posture
   - `C-api-docs`: Public `/openapi.json` & `/swagger.json` exposure
   - `C-graphql`: Read-only GraphQL introspection check
   - `C-auth-gate`: Defensive unauthenticated `GET` verification on `/api/me`, `/api/profile`, `/api/account`, `/api/admin`
   If any check requires approval, run `sentinel approve <assessment_id>` again, then the agent runs `sentinel_run_assessment(dry_run=false)`.
4. **Triage, Retest & Report:** Use `sentinel_get_findings`, `sentinel_explain_finding`, `sentinel_retest_finding` (for passive configuration findings), and `sentinel_generate_report` (`markdown`, `json`, `html`, or `pdf`).

---

## 5. Running Tests

```bash
cd /home/ausu/Desktop/sentinal/sentinel
PATH="$PWD/.venv/bin:$PATH" .venv/bin/pytest -v
```
