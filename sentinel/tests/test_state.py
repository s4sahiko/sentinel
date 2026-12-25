import itertools
import random
import re
import threading
from pathlib import Path

import pytest

from sentinel.core import assessment_state as st, audit
from sentinel.core.db import Database

STATES = st.State.__args__
ACTORS = st.Actor.__args__
DOC = Path(__file__).parents[2] / "sentinel-planning" / "ASSESSMENT_STATE_MACHINE.md"


@pytest.fixture
def db(tmp_path):
    d = Database(tmp_path / "state.db")
    yield d
    d.close()


def force(db, aid, state):
    st.create(db, aid, 10)
    db.conn.execute("UPDATE assessments SET state=? WHERE id=?", (state, aid))


def test_every_state_pair_and_actor(db):
    for n, (src, dst, actor) in enumerate(itertools.product(STATES, STATES, ACTORS)):
        aid = f"A-{n:05d}"
        force(db, aid, src)
        if actor in st.TRANSITIONS.get((src, dst), ()):
            st.transition(db, aid, dst, actor, "test")
            assert st.get(db, aid) == dst
        else:
            with pytest.raises(st.InvalidState):
                st.transition(db, aid, dst, actor, "test")
            assert st.get(db, aid) == src
    assert audit.verify(db.conn)


def test_table_matches_approved_document():
    if not DOC.exists():
        pytest.skip("planning documents not beside this checkout")
    rows = re.findall(r"^\| `(\w+)` \| `(\w+)` \| ([\w ]+) \|", DOC.read_text(), re.M)
    documented = {(a, b): frozenset(who.split(" or ")) for a, b, who in rows}
    assert documented == st.TRANSITIONS


def test_random_walks_never_leave_a_terminal_state(db):
    rng = random.Random(1)
    for n in range(100):
        aid = f"A-w{n:04d}"
        st.create(db, aid, 10)
        reached = None
        for _ in range(40):
            try:
                st.transition(db, aid, rng.choice(STATES), rng.choice(ACTORS), "walk")
            except st.InvalidState:
                pass
            current = st.get(db, aid)
            if reached:
                assert current == reached
            elif current in st.TERMINAL:
                reached = current


def test_agent_cannot_authorize_or_resume(db):
    force(db, "A-auth", "awaiting_authorization")
    force(db, "A-pause", "paused")
    for aid, dst in [("A-auth", "ready"), ("A-pause", "running")]:
        with pytest.raises(st.InvalidState):
            st.transition(db, aid, dst, "agent", "x")


def test_stop_is_idempotent_and_keeps_other_terminal_states(db):
    force(db, "A-run", "running")
    force(db, "A-done", "completed")
    assert st.stop(db, "A-run", "agent", "user_request") == ("running", "stopped")
    assert st.stop(db, "A-run", "agent", "user_request") == ("stopped", "stopped")
    assert st.stop(db, "A-done", "operator", "user_request") == ("completed", "completed")


def test_concurrent_stop_and_resume_always_ends_stopped(tmp_path):
    path = tmp_path / "race.db"
    setup = Database(path)
    for n in range(25):
        aid = f"A-r{n:04d}"
        force(setup, aid, "paused")
        barrier = threading.Barrier(2)

        def act(fn):
            own = Database(path)
            barrier.wait()
            try:
                fn(own)
            except st.InvalidState:
                pass
            finally:
                own.close()

        threads = [threading.Thread(target=act, args=(f,)) for f in (
            lambda d: st.stop(d, aid, "operator", "race"),
            lambda d: st.transition(d, aid, "running", "operator", "race"))]
        [t.start() for t in threads]
        [t.join() for t in threads]
        assert st.get(setup, aid) == "stopped"
    assert audit.verify(setup.conn)
    setup.close()
