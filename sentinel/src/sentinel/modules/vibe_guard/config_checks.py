"""Checks for Supabase migrations and Firebase rules, which are not code patterns."""
import json
import re
from pathlib import Path


def scan(src: Path, files: list[str]) -> list[tuple[str, str, int]]:
    found, tables, secured = [], {}, set()
    for name in files:
        path = src / name
        if name.endswith(".sql"):
            text = re.sub(r"--[^\n]*|/\*[\s\S]*?\*/", lambda m: "\n" * m[0].count("\n"), path.read_text(errors="replace"))
            for m in re.finditer(r"(?i)create\s+table\s+(?:if\s+not\s+exists\s+)?([\w.\"]+)", text):
                tables[m[1].replace('"', "").removeprefix("public.").lower()] = (name, text[:m.start()].count("\n") + 1)
            for m in re.finditer(r"(?i)alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?([\w.\"]+)\s+enable\s+row\s+level\s+security", text):
                secured.add(m[1].replace('"', "").removeprefix("public.").lower())
        elif name.endswith(".rules"):
            for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
                if re.search(r"allow\s[\w\s,]+:\s*if\s+true\s*;", line.split("//")[0]):
                    found.append(("vg-firebase-open", name, number))
        elif Path(name).name == "database.rules.json":
            try:
                rules = json.loads(path.read_text()).get("rules", {})
            except (ValueError, AttributeError):
                continue
            if _has_open_rtdb_rule(rules):
                found.append(("vg-firebase-open", name, 1))
    in_supabase = any(f.startswith("supabase/") or "/supabase/" in f for f in files)
    if in_supabase:
        found += [("vg-rls-missing", f, line) for t, (f, line) in tables.items() if t not in secured and "." not in t]
    return found


def _has_open_rtdb_rule(node) -> bool:
    if not isinstance(node, dict):
        return False
    if node.get(".read") in (True, "true") or node.get(".write") in (True, "true"):
        return True
    return any(_has_open_rtdb_rule(v) for v in node.values())
