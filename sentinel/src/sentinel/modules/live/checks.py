"""Passive and anonymous configuration checks, run through the job proxy."""
import json
import re

from sentinel.modules.live.fingerprint import fingerprint_response

HEADERS = ["content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy"]
PAGE = {"sec-fetch-dest": "document"}


def passive_with_profile(proxy) -> tuple[list[tuple[str, str, str]], dict]:
    """Run passive checks on GET / and return (findings, site_profile)."""
    r = proxy.request("GET", "/", PAGE)
    if "x-sentinel-denied" in r.headers or r.status_code >= 500:
        raise ConnectionError("page not loaded")
    found = [("header-missing", h, f"GET / -> {r.status_code}; no {h}") for h in HEADERS if h not in r.headers]
    for cookie in r.headers.get_list("set-cookie"):
        name, lowered = cookie.split("=")[0], cookie.lower()
        need = ["httponly", "samesite"] + (["secure"] if str(r.url).startswith("https") else [])
        missing = [f for f in need if f not in lowered]
        if missing:
            found.append(("cookie-flags", f"cookie {name}", f"missing {', '.join(missing)}"))
    profile = fingerprint_response(r.status_code, dict(r.headers), r.text[:30_000], "/")
    csp = r.headers.get("content-security-policy", "").lower()
    if csp and any(w in csp for w in ("'unsafe-inline'", "'unsafe-eval'", "script-src *")):
        found.append(("csp-weak", "GET /", "Content-Security-Policy permits unsafe-inline, unsafe-eval, or wildcard script-src"))
    if re.search(r"\d+\.\d+", r.headers.get("x-powered-by", "") or r.headers.get("server", "")):
        val = r.headers.get("x-powered-by") or r.headers.get("server", "")
        found.append(("server-version-leak", "GET /", f"header discloses version: {val[:80]}"))
    return found, profile


def passive(proxy) -> list[tuple[str, str, str]]:
    """(rule, location, evidence) from one page load."""
    found, _ = passive_with_profile(proxy)
    return found


def check_hsts_cache(proxy) -> list[tuple[str, str, str]]:
    """Passive check for HSTS (on HTTPS) and Cache-Control on dynamic/cookie-setting responses."""
    r = proxy.request("GET", "/", PAGE)
    if "x-sentinel-denied" in r.headers or r.status_code >= 500:
        return []
    found = []
    if str(r.url).startswith("https") and "strict-transport-security" not in r.headers:
        found.append(("hsts-missing", "GET /", "HTTPS response missing Strict-Transport-Security"))
    if r.headers.get_list("set-cookie") and "no-store" not in r.headers.get("cache-control", "").lower():
        found.append(("cache-control-missing", "GET /", "response sets cookies without Cache-Control: no-store"))
    return found


def check_api_docs(proxy_for) -> list[tuple[str, str, str]]:
    """Read-only check for publicly exposed OpenAPI/Swagger schemas."""
    found = []
    for path in ("/openapi.json", "/swagger.json"):
        with proxy_for(path) as proxy:
            r = proxy.request("GET", path)
        if r.status_code == 200:
            try:
                doc = json.loads(r.text[:10_000])
                if isinstance(doc, dict) and ("openapi" in doc or "swagger" in doc or "paths" in doc):
                    found.append(("exposed-api-docs", f"GET {path}", f"HTTP 200 OpenAPI/Swagger schema exposed ({len(r.content)} bytes)"))
            except ValueError:
                pass
    return found


def check_graphql(proxy_for) -> list[tuple[str, str, str]]:
    """Read-only GET check for GraphQL introspection."""
    found = []
    path = "/graphql?query=%7B__schema%7Btypes%7Bname%7D%7D%7D"
    with proxy_for(path) as proxy:
        r = proxy.request("GET", path)
    if r.status_code == 200 and "__schema" in r.text[:5000]:
        found.append(("exposed-graphql", "GET /graphql", "GraphQL introspection returned __schema"))
    return found


AUTH_GATE_PATHS = ("/api/me", "/api/profile", "/api/account", "/api/admin", "/admin")


def check_auth_gate(proxy_for, candidate_paths: list[str]) -> list[tuple[str, str, str]]:
    """Defensive read-only check: verify sensitive/account routes require authentication (no payloads)."""
    found = []
    targets = [p for p in candidate_paths if any(p.startswith(prefix) for prefix in AUTH_GATE_PATHS)][:3]
    for path in targets:
        with proxy_for(path) as proxy:
            r = proxy.request("GET", path)
        ctype = r.headers.get("content-type", "").lower()
        if r.status_code == 200 and "application/json" in ctype and r.text.strip() not in ("", "{}", "[]", "null"):
            found.append(("missing-auth", f"GET {path}", f"HTTP 200 JSON response without authentication ({len(r.content)} bytes)"))
    return found


EXPOSED = [("exposed-env", "/.env", r"(?m)^[A-Z][A-Z0-9_]+="), ("exposed-git", "/.git/config", r"\[core\]")]


def active(proxy_for, run: set[str]) -> list[tuple[str, str, str]]:
    """Crafted but read-only requests. `proxy_for(path)` yields a proxy ticketed for exactly that GET."""
    found = []
    for rule, path, signature in EXPOSED:
        if path in run:
            with proxy_for(path) as proxy:
                r = proxy.request("GET", path)
            if r.status_code == 200 and re.search(signature, r.text[:5000]):
                found.append((rule, f"GET {path}", f"HTTP 200 and content matches; body not stored ({len(r.content)} bytes)"))
    if "/" in run:
        with proxy_for("/") as proxy:
            r = proxy.request("GET", "/", {"Origin": "https://sentinel-probe.invalid"})
        if (r.headers.get("access-control-allow-origin") == "https://sentinel-probe.invalid"
                and r.headers.get("access-control-allow-credentials", "").lower() == "true"):
            found.append(("cors-reflect", "GET /", "arbitrary Origin reflected with credentials"))
    return found
