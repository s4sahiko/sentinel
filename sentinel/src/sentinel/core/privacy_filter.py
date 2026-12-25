"""Allowlist filter applied to every MCP response (DATA_PRIVACY_MODEL.md)."""
RANK = {"local_only": 0, "metadata_only": 1, "source_assisted": 2}

ALLOWED_AT = {
    "sentinel_get_findings": {"local_only": {"finding_id", "severity", "status"}, "metadata_only": {"finding_id", "title", "severity", "status"}},
    "sentinel_explain_finding": {"local_only": set(), "metadata_only": {"finding", "summary", "impact", "remediation", "confidence", "cwe", "owasp", "cvss", "references"}},
    "sentinel_generate_report": {"local_only": {"report_id", "partial", "sha256"}, "metadata_only": {"report_id", "partial", "sha256"}},
    "sentinel_get_assessment_status": {"local_only": {"assessment_id", "kind", "parent_id", "state", "phase", "data_mode", "checks",
                                                      "requests_used", "request_budget", "reason_code"},
                                       "metadata_only": {"assessment_id", "kind", "parent_id", "state", "phase", "data_mode", "checks",
                                                        "requests_used", "request_budget", "reason_code", "site_profile", "repo_profile", "verification_result"}},
    "sentinel_discover_application": {"local_only": {"job_id", "assessment_id", "state"},
                                      "metadata_only": {"job_id", "assessment_id", "state", "site_profile"}},
    "sentinel_audit_repository": {"local_only": {"job_id", "assessment_id", "state"},
                                  "metadata_only": {"job_id", "assessment_id", "state", "repo_profile"}}
}


def denied(tool: str, data_mode: str) -> bool:
    return tool in ("sentinel_get_findings", "sentinel_explain_finding") and RANK.get(data_mode, 0) < RANK["metadata_only"]


def filtered(tool: str, data_mode: str, value: dict) -> dict:
    if tool == "sentinel_get_assessment_status" and "assessments" in value:
        return value
    allowed = ALLOWED_AT.get(tool, {}).get(data_mode)
    if allowed is None:
        return value
    if isinstance(value, dict) and "findings" in value:
        return {**value, "findings": [{k: v for k, v in f.items() if k in allowed} for f in value["findings"]]}
    return {k: v for k, v in value.items() if k in allowed or k == "finding_id"}
