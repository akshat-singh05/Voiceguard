"""Append-only audit trail.

Every state change, evaluation commit, rejection and conflict writes exactly one row here, in the
SAME transaction as the change it describes. The table has BEFORE UPDATE/DELETE triggers, so the
trail cannot be edited even by application bugs.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Connection, insert, select
from sqlalchemy import func

from src.db.schema import audit_log


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="milliseconds")


def append(
    conn: Connection,
    *,
    ts: float,
    event_type: str,
    call_pk: int | None = None,
    call_id: str | None = None,
    agent_id: str | None = None,
    status_from: str | None = None,
    status_to: str | None = None,
    severity: str | None = None,
    risk_score: float | None = None,
    policy_version: str | None = None,
    method: str | None = None,
    actor: str | None = None,
    error: str | None = None,
    details: dict[str, Any] | None = None,
) -> int:
    """Insert one audit row and return its sequence number."""
    res = conn.execute(
        insert(audit_log).values(
            ts=ts,
            ts_iso=iso(ts),
            event_type=event_type,
            call_pk=call_pk,
            call_id=call_id,
            agent_id=agent_id,
            status_from=status_from,
            status_to=status_to,
            severity=severity,
            risk_score=risk_score,
            policy_version=policy_version,
            method=method,
            actor=actor,
            error=error,
            details_json=json.dumps(details, sort_keys=True, default=str) if details else None,
        )
    )
    return int(res.inserted_primary_key[0])


def search(
    conn: Connection,
    *,
    call_id: str | None = None,
    event_type: str | None = None,
    since_seq: int = 0,
    limit: int = 100,
) -> list[dict[str, Any]]:
    q = select(audit_log).where(audit_log.c.seq > since_seq).order_by(audit_log.c.seq).limit(min(limit, 1000))
    if call_id:
        q = q.where(audit_log.c.call_id == call_id)
    if event_type:
        q = q.where(audit_log.c.event_type == event_type)
    return [dict(r._mapping) for r in conn.execute(q)]


def count(conn: Connection) -> int:
    return int(conn.execute(select(func.count()).select_from(audit_log)).scalar_one())
