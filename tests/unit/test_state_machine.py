"""INV-04: legal transitions only. Exhaustive over all (src, dst) pairs, not a sample."""

from __future__ import annotations

import itertools

import pytest
from sqlalchemy import text

from src.audit.transitions import StaleState, transition_call
from src.invariants.definitions import (
    CALL_ROW_STATUSES,
    LEGAL_TRANSITIONS,
    CallStatus,
    IllegalTransition,
    assert_transition,
    is_legal_transition,
)

S = CallStatus
EXPECTED_EDGES = {
    (None, S.RECEIVED),
    (None, S.REJECTED),
    (S.RECEIVED, S.QUEUED),
    (S.QUEUED, S.EVALUATING),
    (S.EVALUATING, S.COMPLETED),
    (S.EVALUATING, S.NEEDS_REVIEW),
    (S.EVALUATING, S.FAILED),
    (S.EVALUATING, S.QUEUED),
    (S.FAILED, S.QUEUED),
}


def test_edge_set_is_exactly_the_documented_one():
    actual = {(src, dst) for src, dsts in LEGAL_TRANSITIONS.items() for dst in dsts}
    assert actual == EXPECTED_EDGES


@pytest.mark.parametrize("src,dst", list(itertools.product([None, *S], S)))
def test_every_pair_matches_the_spec(src, dst):
    legal = (src, dst) in EXPECTED_EDGES
    assert is_legal_transition(src, dst) is legal
    if legal:
        assert_transition(src, dst)
    else:
        with pytest.raises(IllegalTransition):
            assert_transition(src, dst)


@pytest.mark.parametrize("terminal", [S.COMPLETED, S.NEEDS_REVIEW, S.REJECTED])
def test_terminal_states_have_no_exit(terminal):
    assert LEGAL_TRANSITIONS[terminal] == frozenset()


def test_cannot_skip_validation_received_to_completed():
    assert not is_legal_transition(S.RECEIVED, S.COMPLETED)
    assert not is_legal_transition(S.QUEUED, S.COMPLETED)


def test_db_status_domain_rejects_unknown_value(db, ingest):
    ingest({"call_id": "x", "transcript": [{"speaker": "agent", "text": "hi"}]})
    with pytest.raises(Exception):
        with db.write() as conn:
            conn.execute(text("UPDATE calls SET status='DONE_ISH'"))


def test_guarded_update_refuses_stale_expectation(db, ingest, clock):
    ingest({"call_id": "x", "transcript": [{"speaker": "agent", "text": "hi"}]})
    with db.write() as conn:
        pk = conn.execute(text("SELECT id FROM calls")).scalar_one()
        with pytest.raises(StaleState):  # call is QUEUED, caller believes it is EVALUATING
            transition_call(conn, call_pk=pk, call_id="x", agent_id="a", src=S.EVALUATING, dst=S.COMPLETED,
                            ts=clock(), actor="t")


def test_illegal_transition_is_rejected_before_touching_db(db, ingest, clock):
    ingest({"call_id": "x", "transcript": [{"speaker": "agent", "text": "hi"}]})
    with db.write() as conn:
        pk = conn.execute(text("SELECT id FROM calls")).scalar_one()
        with pytest.raises(IllegalTransition):
            transition_call(conn, call_pk=pk, call_id="x", agent_id="a", src=S.QUEUED, dst=S.COMPLETED,
                            ts=clock(), actor="t")
        assert conn.execute(text("SELECT status FROM calls")).scalar_one() == "QUEUED"


def test_row_statuses_exclude_rejected():
    assert S.REJECTED not in CALL_ROW_STATUSES
