"""Ingestion: validate -> dedupe -> (call + job + QUEUED + audit) in ONE transaction.

Idempotency is decided inside the same BEGIN IMMEDIATE transaction that inserts, so two threads
racing on one call_id cannot both insert: the second sees the first's committed row.
  same call_id + same SHA-256  -> DUPLICATE   (no-op, HTTP 200, nothing written)
  same call_id + different hash -> CONFLICT   (HTTP 409, audit row, nothing else written)
Invalid input -> REJECTED (HTTP 422): recorded in rejected_records + audit, never raised to the batch.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any, Callable

from sqlalchemy import insert, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from src.audit.log import append, iso
from src.audit.transitions import transition_call
from src.config.policy import Policy
from src.db.engine import Database
from src.db.schema import calls, jobs, rejected_records
from src.ingestion.models import ParsedCall, RejectedPayload, parse_payload
from src.invariants.definitions import CallStatus, assert_transition
from src.safety.text import redact

CREATED, DUPLICATE, CONFLICT, REJECTED = "CREATED", "DUPLICATE", "CONFLICT", "REJECTED"
_HTTP = {CREATED: 201, DUPLICATE: 200, CONFLICT: 409, REJECTED: 422}


@dataclass(frozen=True)
class IngestResult:
    outcome: str
    call_id: str | None = None
    call_pk: int | None = None
    code: str | None = None
    reason: str | None = None

    @property
    def http_status(self) -> int:
        return _HTTP[self.outcome]

    def as_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "call_id": self.call_id,
            "code": self.code,
            "reason": self.reason,
            "status_code": self.http_status,
        }


def canonical_json(obj: Any) -> str:
    # ensure_ascii=True: output is pure ASCII, so lone surrogates / odd Unicode can never break
    # hashing, SQLite storage or UTF-8 encoding.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def payload_hash(canonical: str) -> str:
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def _reject(
    db: Database, *, code: str, reason: str, raw_size: int, excerpt: str, guess: str | None, ts: float, actor: str
) -> IngestResult:
    with db.write() as conn:
        audit_id = append(
            conn,
            ts=ts,
            event_type="INGEST_REJECTED",
            call_id=guess,
            status_from=None,
            status_to=CallStatus.REJECTED.value,
            actor=actor,
            error=f"{code}: {reason}"[:500],
        )
        assert_transition(None, CallStatus.REJECTED)
        conn.execute(
            insert(rejected_records).values(
                received_at=iso(ts),
                code=code,
                reason=reason[:500],
                call_id_guess=guess,
                raw_size=raw_size,
                raw_excerpt=redact(excerpt, 300),
                audit_id=audit_id,
            )
        )
    return IngestResult(REJECTED, call_id=guess, code=code, reason=reason)


def ingest_one(
    db: Database,
    raw: Any,
    *,
    policy: Policy,
    max_attempts: int = 3,
    actor: str = "ingest",
    clock: Callable[[], float] = time.time,
) -> IngestResult:
    """Ingest one payload (dict, or JSON text/bytes). Never raises for bad input."""
    ts = clock()
    limits = policy.limits
    if isinstance(raw, (bytes, bytearray)):
        raw_size = len(raw)
        text_excerpt = bytes(raw[:600]).decode("utf-8", "replace")
    elif isinstance(raw, str):
        raw_size = len(raw.encode("utf-8", "replace"))
        text_excerpt = raw[:600]
    else:
        raw_size, text_excerpt = 0, ""

    def reject(code: str, reason: str, guess: str | None = None) -> IngestResult:
        return _reject(
            db, code=code, reason=reason, raw_size=raw_size, excerpt=text_excerpt, guess=guess, ts=ts, actor=actor
        )

    if raw_size > limits.max_payload_bytes:
        return reject("payload_too_large", f"{raw_size} bytes > limit {limits.max_payload_bytes}")

    obj = raw
    if isinstance(raw, (bytes, bytearray, str)):
        try:
            obj = json.loads(raw)
        except (ValueError, RecursionError) as e:
            return reject("invalid_json", str(e)[:200])

    try:
        canon = canonical_json(obj)
    except (TypeError, ValueError, RecursionError) as e:
        return reject("not_serialisable", str(e)[:200])
    if not text_excerpt:
        text_excerpt = canon[:600]
    raw_size = raw_size or len(canon)
    if raw_size > limits.max_payload_bytes:
        return reject("payload_too_large", f"{raw_size} bytes > limit {limits.max_payload_bytes}")

    try:
        parsed: ParsedCall = parse_payload(obj, limits)
    except RejectedPayload as e:
        return reject(e.code, e.reason, e.call_id_guess)

    digest = payload_hash(canon)
    with db.write() as conn:
        res = conn.execute(
            sqlite_insert(calls)
            .values(
                call_id=parsed.call_id,
                agent_id=parsed.agent_id,
                payload_json=canon,
                payload_hash=digest,
                n_turns=len(parsed.turns),
                started_at=parsed.started_at,
                ingested_at=iso(ts),
                status=CallStatus.RECEIVED.value,
            )
            .on_conflict_do_nothing(index_elements=["call_id"])
        )
        if res.rowcount == 1:
            call_pk = int(res.inserted_primary_key[0])
            assert_transition(None, CallStatus.RECEIVED)
            append(
                conn,
                ts=ts,
                event_type="TRANSITION",
                call_pk=call_pk,
                call_id=parsed.call_id,
                agent_id=parsed.agent_id,
                status_from=None,
                status_to=CallStatus.RECEIVED.value,
                actor=actor,
                details={"payload_hash": digest, "n_turns": len(parsed.turns)},
            )
            conn.execute(
                insert(jobs).values(
                    call_pk=call_pk,
                    status="PENDING",
                    attempts=0,
                    max_attempts=max_attempts,
                    available_at=ts,
                    created_at=ts,
                    updated_at=ts,
                )
            )
            transition_call(
                conn,
                call_pk=call_pk,
                call_id=parsed.call_id,
                agent_id=parsed.agent_id,
                src=CallStatus.RECEIVED,
                dst=CallStatus.QUEUED,
                ts=ts,
                actor=actor,
            )
            return IngestResult(CREATED, call_id=parsed.call_id, call_pk=call_pk)

        existing = conn.execute(
            select(calls.c.id, calls.c.payload_hash).where(calls.c.call_id == parsed.call_id)
        ).one()
        if existing.payload_hash == digest:
            return IngestResult(DUPLICATE, call_id=parsed.call_id, call_pk=int(existing.id))
        append(
            conn,
            ts=ts,
            event_type="CONFLICT_REJECTED",
            call_pk=int(existing.id),
            call_id=parsed.call_id,
            agent_id=parsed.agent_id,
            actor=actor,
            error="same call_id resubmitted with a different payload",
            details={"existing_hash": existing.payload_hash, "new_hash": digest},
        )
        return IngestResult(
            CONFLICT,
            call_id=parsed.call_id,
            call_pk=int(existing.id),
            code="payload_conflict",
            reason="call_id already exists with a different payload",
        )


def ingest_many(
    db: Database, raws: list[Any], *, policy: Policy, max_attempts: int = 3, actor: str = "ingest"
) -> list[IngestResult]:
    """Each record is its own transaction: one bad record can never poison the batch."""
    return [ingest_one(db, r, policy=policy, max_attempts=max_attempts, actor=actor) for r in raws]
