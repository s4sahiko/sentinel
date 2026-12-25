"""Request classification (SECURITY_DESIGN.md 5.2). First match wins; unknown is state-changing."""
import re
from urllib.parse import unquote, urlsplit

DESTRUCTIVE = {"delete", "remove", "destroy", "drop", "purge", "wipe", "reset", "transfer", "pay", "payment", "payments",
               "charge", "refund", "checkout", "send", "invite", "revoke", "deactivate", "disable", "cancel", "unsubscribe"}
ACTION_PARAMS = {"action", "do", "op", "cmd", "method", "_method", "token", "confirm"}
STATIC = re.compile(r"\.(css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|txt|html?)$", re.I)


def words(text: str) -> set[str]:
    text = re.sub(r"([a-z])([A-Z])", r"\1 \2", unquote(text))
    return {w.lower() for w in re.split(r"[^A-Za-z]+", text) if w}


def classify(method: str, target: str, body: str = "", *, navigation: bool = False,
             declared: str | None = None, page_load_gets: bool = False) -> str:
    method = method.upper()
    parts = urlsplit(target)
    if method == "DELETE" or words(parts.path + " " + parts.query + " " + body) & DESTRUCTIVE:
        return "potentially_destructive"
    if method not in ("GET", "HEAD", "OPTIONS"):
        return "read_only_verification" if declared == "read_only_verification" else "controlled_state_change"
    if declared:
        return declared
    keys = {p.split("=")[0].lower() for p in parts.query.split("&") if p}
    if keys & ACTION_PARAMS:
        return "controlled_state_change"
    if navigation or page_load_gets or STATIC.search(parts.path) or (parts.path == "/" and not parts.query):
        return "passive_observation"
    return "controlled_state_change"
