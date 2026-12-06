"""DB-backed job queue and the transactional completion path.

Claim, requeue, complete and fail are each ONE transaction (BEGIN IMMEDIATE). A worker that holds a
lease proves ownership with `lease_token` (a fresh UUID per claim = a fencing token), so a worker
whose lease expired and was re-granted can never commit over the new owner.

Test seam: `complete(..., fault=callable)` lets tests raise at named points *inside* the
transaction to prove nothing half-commits. It is a no-op (None) in production.
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass
from typing import Callable

from sqlalchemy import Connection, insert, text

from src.audit.log import append
from src.audit.transitions import transition_call
from src.db.engine import Database
from src.db.schema import evaluations, violations
from src.evaluation.result import EvaluationResult
from src.invariants.checker import InvariantFailure, PolicyLookup, verify_call
from src.invariants.definitions import CallStatus


# Completion cannot change a call's identity/payload/job-existence (INV-01..03: fixed at ingest, and guarded by
# constraints + triggers), so the commit gate re-checks only the invariants that completion CAN affect.
COMPLETION_GATE = ("INV-04", "INV-05", "INV-06", "INV-07", "INV-08", "INV-09", "INV-10")


class LeaseLost(Exception):
    """This worker no longer owns the job (lease expired and was reclaimed). Nothing was written."""


class InvariantBreach(Exception):
    """The pre-commit gate found an invariant violation; the transaction was rolled back."""

    def __init__(self, failures: list[InvariantFailure]):
        super().__init__("; ".join(str(f) for f in failures[:5]))
        self.failures = failures


@dataclass(frozen=True)
class Claim:
    job_id: int
    call_pk: int
    call_id: str
    agent_id: str
    payload_json: str
    lease_owner: str
    lease_token: str
    attempts: int
    max_attempts: int
    claimed_at: float
    created_at: float


def _reap(conn: Connection, now: float) -> tuple[int, int]:
    """Requeue (or fail, if out of attempts) jobs whose lease expired. Runs inside a claim tx."""
    rows = conn.execute(
        text(
            "SELECT j.id, j.call_pk, j.attempts, j.max_attempts, c.call_id, c.agent_id FROM jobs j "
            "JOIN calls c ON c.id = j.call_pk WHERE j.status = 'LEASED' AND j.lease_expires_at < :now"
        ),
        {"now": now},
    ).all()
    requeued = failed = 0
    for r in rows:
        if r.attempts < r.max_attempts:
            conn.execute(
                text(
                    "UPDATE jobs SET status='PENDING', lease_owner=NULL, lease_token=NULL, lease_expires_at=NULL, "
                    "available_at=:now, last_error='lease expired', updated_at=:now WHERE id=:id AND status='LEASED'"
                ),
                {"now": now, "id": r.id},
            )
            transition_call(
                conn, call_pk=r.call_pk, call_id=r.call_id, agent_id=r.agent_id, src=CallStatus.EVALUATING,
                dst=CallStatus.QUEUED, ts=now, actor="reaper", details={"reason": "lease_expired", "attempt": r.attempts},
            )
            requeued += 1
        else:
            err = f"lease expired after {r.attempts} attempts (max {r.max_attempts})"
            conn.execute(
                text(
                    "UPDATE jobs SET status='FAILED', lease_owner=NULL, lease_token=NULL, lease_expires_at=NULL, "
                    "last_error=:err, updated_at=:now WHERE id=:id AND status='LEASED'"
                ),
                {"now": now, "id": r.id, "err": err},
            )
            transition_call(
                conn, call_pk=r.call_pk, call_id=r.call_id, agent_id=r.agent_id, src=CallStatus.EVALUATING,
                dst=CallStatus.FAILED, ts=now, actor="reaper", error=err, details={"reason": "max_attempts"},
            )
            failed += 1
    return requeued, failed


def reap_expired(db: Database, clock: Callable[[], float] = time.time) -> tuple[int, int]:
    with db.write() as conn:
        return _reap(conn, clock())


def claim_next(
    db: Database, worker_id: str, *, lease_seconds: float, clock: Callable[[], float] = time.time
) -> Claim | None:
    now = clock()
    token = uuid.uuid4().hex
    # Cheap read-only probe (WAL readers never block the writer) so idle workers do not queue for
    # the write lock. The authoritative check is repeated inside the write transaction below.
    with db.read() as conn:
        if conn.execute(
            text(
                "SELECT 1 FROM jobs WHERE (status='PENDING' AND available_at <= :now) "
                "OR (status='LEASED' AND lease_expires_at < :now) LIMIT 1"
            ),
            {"now": now},
        ).first() is None:
            return None
    with db.write() as conn:
        if conn.execute(
            text("SELECT 1 FROM jobs WHERE status='LEASED' AND lease_expires_at < :now LIMIT 1"), {"now": now}
        ).first():
            _reap(conn, now)
        row = conn.execute(
            text(
                "UPDATE jobs SET status='LEASED', lease_owner=:w, lease_token=:t, lease_expires_at=:exp, "
                "attempts=attempts+1, claimed_at=:now, updated_at=:now "
                "WHERE id = (SELECT id FROM jobs WHERE status='PENDING' AND available_at <= :now ORDER BY id LIMIT 1) "
                "RETURNING id, call_pk, attempts, max_attempts, created_at"
            ),
            {"w": worker_id, "t": token, "exp": now + lease_seconds, "now": now},
        ).first()
        if row is None:
            return None
        call = conn.execute(
            text("SELECT call_id, agent_id, payload_json FROM calls WHERE id = :id"), {"id": row.call_pk}
        ).one()
        transition_call(
            conn, call_pk=row.call_pk, call_id=call.call_id, agent_id=call.agent_id, src=CallStatus.QUEUED,
            dst=CallStatus.EVALUATING, ts=now, actor=worker_id, details={"attempt": row.attempts},
        )
        return Claim(
            job_id=row.id, call_pk=row.call_pk, call_id=call.call_id, agent_id=call.agent_id,
            payload_json=call.payload_json, lease_owner=worker_id, lease_token=token, attempts=row.attempts,
            max_attempts=row.max_attempts, claimed_at=now, created_at=row.created_at,
        )


def complete(
    db: Database,
    claim: Claim,
    result: EvaluationResult,
    *,
    lookup: PolicyLookup,
    clock: Callable[[], float] = time.time,
    fault: Callable[[str], None] | None = None,
) -> CallStatus:
    """Atomically: fence on lease -> audit -> evaluation -> violations -> status -> invariant gate -> COMMIT."""
    now = clock()
    final = CallStatus.NEEDS_REVIEW if result.needs_review else CallStatus.COMPLETED
    with db.write() as conn:
        res = conn.execute(
            text(
                "UPDATE jobs SET status='DONE', lease_owner=NULL, lease_token=NULL, lease_expires_at=NULL, "
                "completed_at=:now, updated_at=:now, last_error=NULL "
                "WHERE id=:id AND status='LEASED' AND lease_token=:tok"
            ),
            {"now": now, "id": claim.job_id, "tok": claim.lease_token},
        )
        if res.rowcount != 1:
            raise LeaseLost(f"job {claim.job_id} no longer leased by {claim.lease_owner}")
        audit_id = append(
            conn,
            ts=now,
            event_type="EVALUATION_COMMITTED",
            call_pk=claim.call_pk,
            call_id=claim.call_id,
            agent_id=claim.agent_id,
            status_to=final.value,
            severity=result.severity.name,
            risk_score=result.score,
            policy_version=result.policy_version,
            method=result.method,
            actor=claim.lease_owner,
            details={
                "n_findings": len(result.findings),
                "categories": sorted({f.category.value for f in result.findings}),
                "degraded": result.degraded,
                "conflict": result.conflict,
                "uncertain": result.uncertain,
                "review_reason": result.review_reason,
                "attempt": claim.attempts,
            },
        )
        if fault:
            fault("after_audit")
        ev = conn.execute(
            insert(evaluations).values(
                call_pk=claim.call_pk,
                audit_id=audit_id,
                policy_version=result.policy_version,
                policy_hash=result.policy_hash,
                method=result.method,
                score=result.score,
                severity=result.severity.name,
                n_findings=len(result.findings),
                n_critical_det=result.n_critical_det,
                degraded=int(result.degraded),
                conflict=int(result.conflict),
                uncertain=int(result.uncertain),
                review_reason=result.review_reason,
                summary=_summary(result),
                semantic_json=json.dumps(result.semantic_info, sort_keys=True, default=str),
                duration_ms=result.duration_ms,
                created_at=now,
            )
        )
        eval_id = int(ev.inserted_primary_key[0])
        if fault:
            fault("after_evaluation")
        if result.findings:
            conn.execute(
                insert(violations),
                [
                    {
                        "evaluation_id": eval_id,
                        "call_pk": claim.call_pk,
                        "audit_id": audit_id,
                        "category": f.category.value,
                        "severity": f.severity.name,
                        "source": f.source,
                        "rule_id": f.rule_id,
                        "speaker": f.speaker,
                        "turn_index": f.turn_index,
                        "evidence_strength": f.evidence_strength,
                        "contribution": x,
                        "evidence": f.evidence,
                        "detail_json": json.dumps(f.detail, sort_keys=True, default=str) if f.detail else None,
                    }
                    for f, x in zip(result.findings, result.contributions)
                ],
            )
        if fault:
            fault("after_violations")
        transition_call(
            conn, call_pk=claim.call_pk, call_id=claim.call_id, agent_id=claim.agent_id,
            src=CallStatus.EVALUATING, dst=final, ts=now, actor=claim.lease_owner,
            severity=result.severity.name, risk_score=result.score, policy_version=result.policy_version,
            method=result.method, details={"review_reason": result.review_reason} if result.review_reason else None,
        )
        failures = verify_call(conn, claim.call_pk, lookup, only=COMPLETION_GATE)  # PRE-COMMIT INVARIANT GATE
        if failures:
            raise InvariantBreach(failures)  # leaving the `with` block rolls everything back
    return final


def _summary(result: EvaluationResult) -> str:
    if not result.findings:
        return "no findings"
    cats = sorted({f.category.value for f in result.findings})
    return f"{len(result.findings)} finding(s): {', '.join(cats)}"


def fail_job(
    db: Database,
    claim: Claim,
    error: str,
    *,
    retryable: bool,
    backoff: float = 1.0,
    clock: Callable[[], float] = time.time,
) -> str:
    """Release a claimed job after an error. Returns REQUEUED | FAILED | LEASE_LOST.

    Fail closed: when attempts are exhausted (or the error is not retryable) the call becomes FAILED
    with the error recorded; it is never silently completed.
    """
    now = clock()
    err = error[:1000]
    with db.write() as conn:
        j = conn.execute(
            text("SELECT status, lease_token, attempts, max_attempts FROM jobs WHERE id = :id"), {"id": claim.job_id}
        ).one()
        if j.status != "LEASED" or j.lease_token != claim.lease_token:
            return "LEASE_LOST"
        if retryable and j.attempts < j.max_attempts:
            conn.execute(
                text(
                    "UPDATE jobs SET status='PENDING', lease_owner=NULL, lease_token=NULL, lease_expires_at=NULL, "
                    "available_at=:avail, last_error=:err, updated_at=:now WHERE id=:id"
                ),
                {"avail": now + backoff * j.attempts, "err": err, "now": now, "id": claim.job_id},
            )
            transition_call(
                conn, call_pk=claim.call_pk, call_id=claim.call_id, agent_id=claim.agent_id, src=CallStatus.EVALUATING,
                dst=CallStatus.QUEUED, ts=now, actor=claim.lease_owner, error=err,
                details={"reason": "retryable_error", "attempt": j.attempts},
            )
            return "REQUEUED"
        conn.execute(
            text(
                "UPDATE jobs SET status='FAILED', lease_owner=NULL, lease_token=NULL, lease_expires_at=NULL, "
                "last_error=:err, completed_at=:now, updated_at=:now WHERE id=:id"
            ),
            {"err": err, "now": now, "id": claim.job_id},
        )
        transition_call(
            conn, call_pk=claim.call_pk, call_id=claim.call_id, agent_id=claim.agent_id, src=CallStatus.EVALUATING,
            dst=CallStatus.FAILED, ts=now, actor=claim.lease_owner, error=err,
            details={"reason": "retryable_exhausted" if retryable else "fatal", "attempt": j.attempts},
        )
        return "FAILED"


def record_breach(db: Database, claim: Claim, breach: InvariantBreach, clock: Callable[[], float] = time.time) -> None:
    """After a gate rollback: leave an INVARIANT_VIOLATION audit row (separate tx), then fail closed."""
    with db.write() as conn:
        append(
            conn, ts=clock(), event_type="INVARIANT_VIOLATION", call_pk=claim.call_pk, call_id=claim.call_id,
            agent_id=claim.agent_id, actor=claim.lease_owner, error=str(breach)[:500],
            details={"failures": [str(f) for f in breach.failures[:10]]},
        )
    fail_job(db, claim, f"invariant violation: {breach}", retryable=False, clock=clock)


def requeue_failed(
    db: Database, call_ids: list[str] | None = None, *, actor: str = "admin", clock: Callable[[], float] = time.time
) -> int:
    """Admin reprocess: FAILED -> QUEUED with a fresh attempt budget. Evaluated calls are never re-run."""
    now = clock()
    n = 0
    with db.write() as conn:
        q = "SELECT j.id, j.call_pk, c.call_id, c.agent_id FROM jobs j JOIN calls c ON c.id=j.call_pk WHERE j.status='FAILED'"
        params: dict = {}
        if call_ids is not None:
            if not call_ids:
                return 0
            q += " AND c.call_id IN (" + ",".join(f":c{i}" for i in range(len(call_ids))) + ")"
            params = {f"c{i}": cid for i, cid in enumerate(call_ids)}
        for r in conn.execute(text(q), params).all():
            conn.execute(
                text(
                    "UPDATE jobs SET status='PENDING', attempts=0, available_at=:now, updated_at=:now WHERE id=:id AND status='FAILED'"
                ),
                {"now": now, "id": r.id},
            )
            transition_call(
                conn, call_pk=r.call_pk, call_id=r.call_id, agent_id=r.agent_id, src=CallStatus.FAILED,
                dst=CallStatus.QUEUED, ts=now, actor=actor, details={"reason": "admin_reprocess"},
            )
            n += 1
    return n
