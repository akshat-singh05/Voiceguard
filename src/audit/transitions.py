"""The ONLY way a calls.status changes after birth.

Guarded UPDATE: `WHERE id=:id AND status=:expected`. If another actor already moved the call,
rowcount is 0 and we raise StaleState, so a stale worker can never overwrite a newer state.
Every successful change writes its audit row in the same transaction.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import Connection, update

from src.audit.log import append
from src.db.schema import calls
from src.invariants.definitions import CallStatus, assert_transition


class StaleState(Exception):
    """The call was not in the state the caller believed it was in."""


def transition_call(
    conn: Connection,
    *,
    call_pk: int,
    call_id: str,
    agent_id: str,
    src: CallStatus,
    dst: CallStatus,
    ts: float,
    actor: str,
    error: str | None = None,
    details: dict[str, Any] | None = None,
    severity: str | None = None,
    risk_score: float | None = None,
    policy_version: str | None = None,
    method: str | None = None,
) -> int:
    assert_transition(src, dst)  # raises IllegalTransition before touching the DB
    res = conn.execute(
        update(calls).where(calls.c.id == call_pk, calls.c.status == src.value).values(status=dst.value)
    )
    if res.rowcount != 1:
        raise StaleState(f"call {call_id}: expected {src.value}, state changed concurrently")
    return append(
        conn,
        ts=ts,
        event_type="TRANSITION",
        call_pk=call_pk,
        call_id=call_id,
        agent_id=agent_id,
        status_from=src.value,
        status_to=dst.value,
        actor=actor,
        error=error,
        details=details,
        severity=severity,
        risk_score=risk_score,
        policy_version=policy_version,
        method=method,
    )
