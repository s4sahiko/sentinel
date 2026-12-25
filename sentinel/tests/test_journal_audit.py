import subprocess
import sys
from pathlib import Path

import pytest

from sentinel.core import assessment_state as st, audit, journal
from sentinel.core.db import Database

SRC = str(Path(__file__).parents[1] / "src")


def running(path, budget=5):
    db = Database(path)
    st.create(db, "A-test", budget)
    st.transition(db, "A-test", "ready", "operator", "signed")
    st.transition(db, "A-test", "running", "agent", "start")
    return db


def test_budget_is_spent_by_intent(tmp_path):
    db = running(tmp_path / "s.db", budget=2)
    journal.intend(db, "A-test", "C-1", "passive_observation")
    journal.intend(db, "A-test", "C-1", "passive_observation")
    with pytest.raises(journal.Refused, match="BUDGET_EXHAUSTED"):
        journal.intend(db, "A-test", "C-1", "passive_observation")


@pytest.mark.parametrize("level", ["potentially_destructive", "prohibited", "anything"])
def test_unsendable_classes_are_refused(tmp_path, level):
    db = running(tmp_path / "s.db")
    with pytest.raises(journal.Refused, match="SIDE_EFFECT_BLOCKED"):
        journal.intend(db, "A-test", "C-1", level)
    assert journal.used(db, "A-test") == 0


def test_nothing_is_sent_after_stop(tmp_path):
    db = running(tmp_path / "s.db")
    st.stop(db, "A-test", "agent", "user_request")
    with pytest.raises(journal.Refused, match="STOPPED"):
        journal.intend(db, "A-test", "C-1", "passive_observation")


def test_killed_engine_never_replays_a_write(tmp_path):
    path = tmp_path / "s.db"
    running(path).close()
    code = f"""
import os, sys
sys.path.insert(0, {SRC!r})
from sentinel.core import journal
from sentinel.core.db import Database
db = Database({str(path)!r})
journal.intend(db, "A-test", "C-write", "controlled_state_change")
journal.intend(db, "A-test", "C-read", "read_only_verification")
os.kill(os.getpid(), 9)
"""
    assert subprocess.run([sys.executable, "-c", code]).returncode == -9
    db = Database(path)
    assert journal.recover(db) == {"A-test": ["C-write"]}
    assert st.get(db, "A-test") == "paused"
    assert journal.used(db, "A-test") == 2  # spent units are not returned
    st.transition(db, "A-test", "running", "operator", "resume")
    with pytest.raises(journal.Refused, match="SIDE_EFFECT_BLOCKED"):
        journal.intend(db, "A-test", "C-write", "controlled_state_change")
    journal.intend(db, "A-test", "C-read", "read_only_verification")


def test_recovery_fails_closed_on_altered_audit_log(tmp_path):
    db = running(tmp_path / "s.db")
    db.conn.execute("UPDATE audit SET entry=replace(entry,'agent','operator') WHERE seq=3")
    journal.recover(db)
    assert st.get(db, "A-test") == "failed"


def test_audit_detects_deletion_and_anchored_truncation(tmp_path):
    db = running(tmp_path / "s.db")
    head = db.conn.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()[0]
    assert audit.verify(db.conn, head)
    db.conn.execute("DELETE FROM audit WHERE seq=3")
    assert audit.verify(db.conn)           # documented limit: unanchored truncation is invisible
    assert not audit.verify(db.conn, head)  # an anchor exposes it
    db.conn.execute("DELETE FROM audit WHERE seq=1")
    assert not audit.verify(db.conn)


def test_database_is_private(tmp_path):
    running(tmp_path / "home" / "s.db").close()
    assert (tmp_path / "home").stat().st_mode & 0o777 == 0o700
    assert (tmp_path / "home" / "s.db").stat().st_mode & 0o777 == 0o600
