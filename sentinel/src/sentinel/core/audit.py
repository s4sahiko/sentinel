"""Hash-chained audit log. It exposes edits and gaps; it cannot expose truncation of the newest entries
unless a later signature anchors the head (M2)."""
import hashlib
import json
from datetime import datetime, timezone

GENESIS = "0" * 64


def _hash(previous: str, entry: str) -> str:
    return hashlib.sha256(f"{previous}\n{entry}".encode()).hexdigest()


def append(conn, event: str, **fields: str | int | None) -> str:
    """Call inside Database.transaction() so the entry commits together with what it describes."""
    if not conn.in_transaction:
        raise RuntimeError("audit entries must be written inside a transaction")
    row = conn.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    seq, previous = (row[0] + 1, row[1]) if row else (1, GENESIS)
    entry = json.dumps({"seq": seq, "at": datetime.now(timezone.utc).isoformat(), "event": event, **fields},
                       sort_keys=True, separators=(",", ":"))
    digest = _hash(previous, entry)
    conn.execute("INSERT INTO audit VALUES(?,?,?)", (seq, entry, digest))
    return digest


def verify(conn, anchored_head: str | None = None) -> bool:
    previous, seen = GENESIS, []
    for expected_seq, (seq, entry, digest) in enumerate(conn.execute("SELECT * FROM audit ORDER BY seq"), 1):
        if seq != expected_seq or json.loads(entry)["seq"] != seq or _hash(previous, entry) != digest:
            return False
        previous = digest
        seen.append(digest)
    return anchored_head is None or anchored_head in seen
