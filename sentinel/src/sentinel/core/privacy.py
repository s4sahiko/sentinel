"""Redaction. Best effort: it is NOT what permits sending source (the signed data mode is)."""
import re

PATTERNS = [
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)",
    r"\b(ghp|gho|ghs|github_pat|sk|sk_live|sk_test|xox[bap]|AKIA)[-_A-Za-z0-9]{12,}",
    r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{5,}",
    r"(?i)\b(authorization|cookie|set-cookie)\s*:\s*[^\n]+",
    r"(?i)\b[a-z_]*(password|passwd|secret|token|api_?key)[a-z_]*[\"']?\s*[:=]\s*[\"']?[^\s\"',;)}]{4,}",
    r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@",
    r"\b[A-Za-z0-9+/_-]{32,}={0,2}",
]


def redact(text: str) -> str:
    for pattern in PATTERNS:
        text = re.sub(pattern, "[REDACTED]", text)
    return text
