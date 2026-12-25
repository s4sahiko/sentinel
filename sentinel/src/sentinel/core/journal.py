"""Request intent journal: budget accounting and crash recovery without replaying writes."""
from typing import Literal

from . import assessment_state, audit
from .db import Database

SideEffect = Literal["passive_observation", "read_only_verification", "controlled_state_change"]
SENDABLE = frozenset({"passive_observation", "read_only_verification", "controlled_state_change"})


class Refused(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def used(db: Database, assessment_id: str) -> int:
    return db.conn.execute("SELECT COUNT(*) FROM journal WHERE assessment_id=?", (assessment_id,)).fetchone()[0]


def intend(db: Database, assessment_id: str, check_id: str, side_effect: SideEffect) -> int:
    """Durably record a request BEFORE sending it. State, budget and replay checks are atomic with the write."""
    if side_effect not in SENDABLE:
        raise Refused("SIDE_EFFECT_BLOCKED")
    with db.transaction() as c:
        row = c.execute("SELECT state, budget FROM assessments WHERE id=?", (assessment_id,)).fetchone()
        if not row:
            raise Refused("NOT_FOUND")
        state, budget = row
        if state != "running":
            raise Refused("STOPPED" if state == "stopped" else "INVALID_STATE")
        if c.execute("SELECT 1 FROM indeterminate WHERE assessment_id=? AND check_id=?",
                     (assessment_id, check_id)).fetchone():
            raise Refused("SIDE_EFFECT_BLOCKED")
        if c.execute("SELECT COUNT(*) FROM journal WHERE assessment_id=?", (assessment_id,)).fetchone()[0] >= budget:
            raise Refused("BUDGET_EXHAUSTED")
        return c.execute("INSERT INTO journal(assessment_id, check_id, side_effect) VALUES(?,?,?)",
                         (assessment_id, check_id, side_effect)).lastrowid


def complete(db: Database, seq: int, outcome: Literal["response", "error"]) -> None:
    with db.transaction() as c:
        if c.execute("UPDATE journal SET outcome=? WHERE seq=? AND outcome IS NULL", (outcome, seq)).rowcount != 1:
            raise Refused("INVALID_STATE")


def recover(db: Database) -> dict[str, list[str]]:
    """Run once at engine start, before any job. Returns indeterminate check ids per recovered assessment."""
    result: dict[str, list[str]] = {}
    ids = [r[0] for r in db.conn.execute("SELECT id FROM assessments WHERE state IN ('running','interrupted')")]
    for aid in ids:
        with db.transaction() as c:
            if c.execute("SELECT state FROM assessments WHERE id=?", (aid,)).fetchone()[0] == "running":
                assessment_state.move(c, aid, "interrupted", "engine", "engine_restart")
        intact = audit.verify(db.conn)
        with db.transaction() as c:
            if c.execute("SELECT state FROM assessments WHERE id=?", (aid,)).fetchone()[0] != "interrupted":
                continue  # stopped or cancelled meanwhile
            if not intact:
                assessment_state.move(c, aid, "failed", "engine", "integrity_failure")
                continue
            unsafe = sorted({r[0] for r in c.execute(
                "SELECT check_id FROM journal WHERE assessment_id=? AND outcome IS NULL "
                "AND side_effect='controlled_state_change'", (aid,))})
            c.executemany("INSERT OR IGNORE INTO indeterminate VALUES(?,?)", [(aid, x) for x in unsafe])
            assessment_state.move(c, aid, "paused", "engine", "reconciled")
            result[aid] = unsafe
    return result
