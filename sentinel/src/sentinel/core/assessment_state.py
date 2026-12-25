"""The only code allowed to write an assessment's state (ASSESSMENT_STATE_MACHINE.md).

M1 limit: `actor` is taken on trust. Signature checks for operator actions arrive in M2, so nothing
may expose these functions to an agent before then.
"""
from typing import Literal

from . import audit
from .db import Database

State = Literal["awaiting_authorization", "ready", "running", "awaiting_approval", "paused",
                "interrupted", "completed", "failed", "stopped", "cancelled"]
Actor = Literal["agent", "operator", "engine"]

TERMINAL = frozenset({"completed", "failed", "stopped", "cancelled"})
_OP, _EN, _ANY = frozenset({"operator"}), frozenset({"engine"}), frozenset({"agent", "operator"})

TRANSITIONS: dict[tuple[str, str], frozenset[str]] = {
    ("awaiting_authorization", "ready"): _OP,
    ("awaiting_authorization", "cancelled"): _OP,
    ("ready", "running"): _ANY,
    ("ready", "awaiting_approval"): _EN,
    ("ready", "completed"): _OP,
    ("ready", "cancelled"): _OP,
    ("running", "ready"): _EN,
    ("running", "awaiting_approval"): _EN,
    ("running", "completed"): _EN,
    ("running", "paused"): frozenset({"operator", "engine"}),
    ("running", "interrupted"): _EN,
    ("running", "failed"): _EN,
    ("awaiting_approval", "ready"): _OP,
    ("awaiting_approval", "completed"): _OP,
    ("awaiting_approval", "cancelled"): _OP,
    ("paused", "running"): _OP,
    ("paused", "completed"): _OP,
    ("paused", "cancelled"): _OP,
    ("interrupted", "paused"): _EN,
    ("interrupted", "failed"): _EN,
    ("interrupted", "cancelled"): _OP,
}
for _state in ("awaiting_authorization", "ready", "running", "awaiting_approval", "paused", "interrupted"):
    TRANSITIONS[_state, "stopped"] = _ANY


class InvalidState(Exception):
    code = "INVALID_STATE"


class NotFound(Exception):
    code = "NOT_FOUND"


def create(db: Database, assessment_id: str, budget: int) -> None:
    with db.transaction() as c:
        c.execute("INSERT INTO assessments(id, state, budget) VALUES(?, 'awaiting_authorization', ?)", (assessment_id, budget))
        audit.append(c, "created", assessment=assessment_id)


def get(db: Database, assessment_id: str) -> State:
    row = db.conn.execute("SELECT state FROM assessments WHERE id=?", (assessment_id,)).fetchone()
    if not row:
        raise NotFound(assessment_id)
    return row[0]


def move(c, assessment_id: str, to: State, actor: Actor, reason: str) -> None:
    """Transition inside an open transaction. The read and write are atomic."""
    row = c.execute("SELECT state FROM assessments WHERE id=?", (assessment_id,)).fetchone()
    if not row:
        raise NotFound(assessment_id)
    if actor not in TRANSITIONS.get((row[0], to), ()):
        raise InvalidState(f"{actor} cannot move {row[0]} to {to}")
    c.execute("UPDATE assessments SET state=? WHERE id=?", (to, assessment_id))
    audit.append(c, "transition", assessment=assessment_id, source=row[0], target=to, actor=actor, reason=reason)


def transition(db: Database, assessment_id: str, to: State, actor: Actor, reason: str) -> None:
    with db.transaction() as c:
        move(c, assessment_id, to, actor, reason)


def stop(db: Database, assessment_id: str, actor: Literal["agent", "operator"], reason: str) -> tuple[State, State]:
    """Idempotent: a terminal assessment is left unchanged. Returns (previous, current)."""
    with db.transaction() as c:
        row = c.execute("SELECT state FROM assessments WHERE id=?", (assessment_id,)).fetchone()
        if not row:
            raise NotFound(assessment_id)
        if row[0] in TERMINAL:
            return row[0], row[0]
        move(c, assessment_id, "stopped", actor, reason)
        return row[0], "stopped"
