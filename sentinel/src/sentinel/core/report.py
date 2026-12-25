"""Markdown and JSON reports with an honest coverage matrix. Never claims an application is secure."""
import hashlib
import html
import json
from pathlib import Path

from sentinel.core import rules
from sentinel.core.orchestrator import Orchestrator

CATEGORIES = ["configuration", "authentication", "authorization", "injection", "dependencies", "secrets"]
CONFIG_RULES = {"header-missing", "cookie-flags", "cors-reflect", "exposed-env", "exposed-git",
                "exposed-api-docs", "exposed-graphql", "server-version-leak", "hsts-missing", "csp-weak",
                "cache-control-missing",
                "vg-jwt-no-verify", "vg-sql-string", "vg-unsafe-html", "vg-eval", "vg-cors-credentials",
                "vg-client-user-id", "vg-public-secret", "vg-debug", "vg-insecure-cookie", "vg-tls-off",
                "vg-rls-missing", "vg-firebase-open"}


def coverage(findings: list[dict]) -> dict:
    by_rule = {f.get("rule_id", "") for f in findings}
    result = {}
    for cat in CATEGORIES:
        if cat == "configuration":
            result[cat] = "vulnerability identified" if (by_rule & CONFIG_RULES) else "tested, no finding"
        elif cat == "authentication":
            result[cat] = "vulnerability identified" if ("missing-auth" in by_rule or "vg-jwt-no-verify" in by_rule) else "not tested"
        elif cat == "dependencies":
            result[cat] = "vulnerability identified" if "dependency" in by_rule else "tested, no finding"
        elif cat == "secrets":
            result[cat] = "vulnerability identified" if "secret" in by_rule else "tested, no finding"
        else:
            result[cat] = "not tested"
    return result


def markdown(assessment_id: str, findings: list[dict], cov: dict) -> str:
    lines = [f"# SENTINEL report: {assessment_id}", "", "This assessment does not show that the application is secure overall.", "",
             "## Coverage", "", "| Category | Status |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in cov.items()]
    lines += ["", "## Findings", ""]
    if not findings:
        lines.append("No findings were recorded.")
    for f in findings:
        lines.append(f"### {f['title']} — {f['severity']} ({f['status']})\n\nLocation: `{f.get('location') or 'n/a'}`\n")
    return "\n".join(lines)


def render_html(assessment_id: str, findings: list[dict], cov: dict) -> str:
    rows = "".join(f"<tr><td>{html.escape(k)}</td><td>{html.escape(v)}</td></tr>" for k, v in cov.items())
    cards = "".join(
        f"<li><strong>{html.escape(f['title'])}</strong> — {html.escape(f['severity'])} "
        f"({html.escape(f['status'])}) <code>{html.escape(str(f.get('location') or 'n/a'))}</code></li>"
        for f in findings
    ) or "<li>No findings were recorded.</li>"
    return (
        f"<!doctype html><html><head><meta charset='utf-8'><title>SENTINEL {html.escape(assessment_id)}</title>"
        f"<style>body{{font-family:system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem}}"
        f"table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ccc;padding:6px 10px;text-align:left}}</style>"
        f"</head><body><h1>SENTINEL report: {html.escape(assessment_id)}</h1>"
        f"<p>This assessment does not show that the application is secure overall.</p>"
        f"<h2>Coverage</h2><table><tr><th>Category</th><th>Status</th></tr>{rows}</table>"
        f"<h2>Findings</h2><ul>{cards}</ul></body></html>"
    )


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def render_pdf(assessment_id: str, findings: list[dict], cov: dict) -> bytes:
    """Minimal pure-Python PDF 1.4 report writer (no external dependencies)."""
    lines = [
        f"SENTINEL Report: {assessment_id}",
        "This assessment does not show that the application is secure overall.",
        "",
        "Coverage:",
    ] + [f"  - {k}: {v}" for k, v in cov.items()] + ["", "Findings:"]
    if not findings:
        lines.append("  No findings were recorded.")
    for f in findings[:40]:
        lines.append(f"  - [{f['severity'].upper()}] {f['title']} ({f['status']}) @ {f.get('location') or 'n/a'}")

    text_ops = ["BT", "/F1 10 Tf", "50 760 Td", "14 TL"]
    for i, line in enumerate(lines):
        safe = _pdf_escape(line.encode("latin-1", "replace").decode("latin-1")[:95])
        text_ops.append(f"({safe}) Tj" if i == 0 else f"T* ({safe}) Tj")
    text_ops.append("ET")
    stream = "\n".join(text_ops).encode("latin-1")

    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        f"4 0 obj << /Length {len(stream)} >> stream\n".encode() + stream + b"\nendstream endobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode())
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode())
    out.extend(f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode())
    return bytes(out)


def generate(o: Orchestrator, assessment_id: str, fmt: str) -> dict:
    if fmt not in ("markdown", "json", "html", "pdf"):
        raise ValueError("NOT_SUPPORTED")
    findings = o.findings(assessment_id)
    rule_rows = o.db.conn.execute("SELECT rule_id FROM findings WHERE assessment_id=?", (assessment_id,)).fetchall()
    cov = coverage([{**f, "rule_id": r[0]} for f, r in zip(findings, rule_rows)])
    out_dir = o.home / "assessments" / assessment_id / "reports"
    out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if fmt == "pdf":
        raw = render_pdf(assessment_id, findings, cov)
        path = out_dir / "report.pdf"
        path.write_bytes(raw)
    else:
        if fmt == "markdown":
            content, ext = markdown(assessment_id, findings, cov), "md"
        elif fmt == "html":
            content, ext = render_html(assessment_id, findings, cov), "html"
        else:
            content, ext = json.dumps({"assessment_id": assessment_id, "findings": findings, "coverage": cov}, indent=2), "json"
        raw = content.encode()
        path = out_dir / f"report.{ext}"
        path.write_bytes(raw)
    path.chmod(0o600)
    digest = hashlib.sha256(raw).hexdigest()
    report_id = f"R-{digest[:8]}"
    with o.db.transaction() as c:
        c.execute("INSERT OR REPLACE INTO reports VALUES(?,?,?,?,0)", (report_id, assessment_id, str(path), digest))
    return {"report_id": report_id, "partial": False, "path": str(path), "sha256": digest}
