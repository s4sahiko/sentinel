"""Site fingerprinting: understand what kind of application is being tested before planning checks."""
import re


def fingerprint_response(status_code: int, headers: dict[str, str], body: str, path: str = "/") -> dict:
    """Classify site type, frameworks, auth signals, and API surfaces from a passive HTTP response."""
    lower_headers = {k.lower(): v for k, v in headers.items()}
    server = lower_headers.get("server", "")
    powered = lower_headers.get("x-powered-by", "")
    ctype = lower_headers.get("content-type", "").lower()
    set_cookies = lower_headers.get("set-cookie", "").lower()
    sample = body[:30_000]

    frameworks: list[str] = []
    auth_signals: list[str] = []
    api_surfaces: list[str] = []

    # Framework & stack detection
    if "next.js" in powered.lower() or "__NEXT_DATA__" in sample or "/_next/" in sample:
        frameworks.append("Next.js")
    if "react" in sample.lower() or "data-reactroot" in sample.lower():
        if "React" not in frameworks:
            frameworks.append("React")
    if "ng-version" in sample or "angular" in sample.lower():
        frameworks.append("Angular")
    if "__nuxt" in sample.lower() or "/_nuxt/" in sample:
        frameworks.append("Nuxt")
    if "vite" in sample.lower() or "/@vite/" in sample:
        frameworks.append("Vite")
    if "express" in powered.lower():
        frameworks.append("Express")
    if "uvicorn" in server.lower() or "fastapi" in sample.lower():
        frameworks.append("FastAPI")
    if "werkzeug" in server.lower() or "flask" in powered.lower():
        frameworks.append("Flask")
    if "django" in powered.lower() or "csrftoken" in set_cookies:
        frameworks.append("Django")
    if "supabase" in sample.lower():
        frameworks.append("Supabase")
    if "firebase" in sample.lower() or "firebaseapp.com" in sample.lower():
        frameworks.append("Firebase")

    # Auth signals
    if set_cookies:
        auth_signals.append("session_cookie")
    if "www-authenticate" in lower_headers:
        if "bearer" in lower_headers["www-authenticate"].lower():
            auth_signals.append("jwt_bearer")
        else:
            auth_signals.append("http_auth")
    if re.search(r"(login|signin|sign-in|oauth|auth/callback)", sample, re.I):
        auth_signals.append("login_flow")

    # API surface signals
    if "application/json" in ctype:
        api_surfaces.append("rest_json")
    if "swagger" in sample.lower() or "openapi" in sample.lower():
        api_surfaces.append("openapi")
    if "graphql" in sample.lower() or "__schema" in sample:
        api_surfaces.append("graphql")
    if re.search(r"[\"']/api/", sample):
        api_surfaces.append("api_endpoints")

    # Site type classification
    is_html = "text/html" in ctype or "<html" in sample.lower()
    if "application/json" in ctype and not is_html:
        site_type = "graphql_api" if "graphql" in api_surfaces else "rest_api"
    elif "Next.js" in frameworks or "Nuxt" in frameworks or "Django" in frameworks:
        site_type = "ssr_web_app"
    elif is_html and ("React" in frameworks or "Angular" in frameworks or "Vite" in frameworks):
        site_type = "hybrid_web_api" if api_surfaces else "spa"
    elif is_html:
        site_type = "hybrid_web_api" if (api_surfaces or auth_signals) else "web_app"
    else:
        site_type = "unknown"

    # Recommended test categories tailored to the site type
    recommended = ["configuration"]
    if auth_signals or site_type in ("ssr_web_app", "hybrid_web_api", "rest_api"):
        recommended.append("authentication")
        recommended.append("authorization")

    return {
        "site_type": site_type,
        "frameworks": sorted(set(frameworks)),
        "auth_signals": sorted(set(auth_signals)),
        "api_surfaces": sorted(set(api_surfaces)),
        "server": server or None,
        "powered_by": powered or None,
        "recommended_categories": recommended,
    }


def fingerprint_repo(src, files: list[str]) -> dict:
    """Classify repository stack, frameworks, BaaS, and auth libraries from staged files."""
    from pathlib import Path
    root = Path(src)
    frameworks: list[str] = []
    auth_libs: list[str] = []
    baas: list[str] = []
    languages: set[str] = set()

    for f in files:
        ext = Path(f).suffix.lower()
        if ext in (".ts", ".tsx"):
            languages.add("TypeScript")
        elif ext in (".js", ".jsx", ".mjs", ".cjs"):
            languages.add("JavaScript")
        elif ext == ".py":
            languages.add("Python")
        elif ext == ".sql":
            languages.add("SQL")

    pkg_path = root / "package.json"
    if pkg_path.exists():
        text = pkg_path.read_text(errors="replace").lower()
        for needle, label in (("next", "Next.js"), ("react", "React"), ("express", "Express"),
                              ("fastify", "Fastify"), ("@angular/core", "Angular"), ("vite", "Vite")):
            if f'"{needle}"' in text:
                frameworks.append(label)
        for needle, label in (("jsonwebtoken", "JWT"), ("next-auth", "NextAuth"), ("passport", "Passport"), ("@supabase/auth", "Supabase Auth")):
            if needle in text:
                auth_libs.append(label)
        if "@supabase/" in text:
            baas.append("Supabase")
        if "firebase" in text:
            baas.append("Firebase")

    for py_dep in ("pyproject.toml", "requirements.txt"):
        p = root / py_dep
        if p.exists():
            text = p.read_text(errors="replace").lower()
            for needle, label in (("fastapi", "FastAPI"), ("flask", "Flask"), ("django", "Django")):
                if needle in text:
                    frameworks.append(label)
            for needle, label in (("pyjwt", "PyJWT"), ("python-jose", "JOSE"), ("authlib", "Authlib")):
                if needle in text:
                    auth_libs.append(label)

    if any(f.startswith("supabase/") or "/supabase/" in f for f in files) and "Supabase" not in baas:
        baas.append("Supabase")
    if any(f.endswith(".rules") or Path(f).name == "database.rules.json" for f in files) and "Firebase" not in baas:
        baas.append("Firebase")

    return {
        "languages": sorted(languages),
        "frameworks": sorted(set(frameworks)),
        "auth_libraries": sorted(set(auth_libs)),
        "baas": sorted(set(baas)),
    }

