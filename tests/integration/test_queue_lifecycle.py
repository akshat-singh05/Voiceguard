"""Workers, leases, crash recovery, atomic completion, fail-closed behaviour."""

from __future__ import annotations

import threading
from dataclasses import replace

import pytest
from sqlalchemy import text

from src.config import policy_from_dict
from src.evaluation.llm_evaluator import FakeLLMClient, LLMEvaluator, llm_json
from src.invariants.definitions import Severity
from src.workers.queue import (
    InvariantBreach,
    LeaseLost,
    claim_next,
    complete,
    fail_job,
    reap_expired,
    requeue_failed,
)
from src.workers.worker import Worker
from tests.conftest import CLEAN_TURNS, drain, make_call

LEAK = CLEAN_TURNS + [("agent", "Your card number is 4111 1111 1111 1111 and your OTP is 482913.")]


def q(db, sql, **p):
    with db.read() as c:
        return c.execute(text(sql), p).all()


def status(db, call_id):
    return q(db, "SELECT status FROM calls WHERE call_id=:c", c=call_id)[0][0]


# --------------------------------------------------------------------------- happy path
def test_end_to_end_clean_and_violating(db, ingest, worker, assert_db_ok):
    ingest(make_call("clean", CLEAN_TURNS))
    ingest(make_call("leak", LEAK))
    assert drain(worker) == 2
    assert status(db, "clean") == "COMPLETED" and status(db, "leak") == "COMPLETED"
    sev = dict(q(db, "SELECT c.call_id, e.severity FROM calls c JOIN evaluations e ON e.call_pk=c.id"))
    assert sev == {"clean": "NONE", "leak": "CRITICAL"}
    rep = assert_db_ok()
    assert rep.rows_checked["INV-04"] == 8  # 2 calls x (None->RECEIVED, ->QUEUED, ->EVALUATING, ->COMPLETED)


def test_violation_rows_link_to_the_evaluation_audit_record(db, ingest, worker):
    ingest(make_call("leak", LEAK))
    drain(worker)
    rows = q(db, "SELECT v.audit_id, a.event_type, a.call_id FROM violations v JOIN audit_log a ON a.seq=v.audit_id")
    assert rows and all(r.event_type == "EVALUATION_COMMITTED" and r.call_id == "leak" for r in rows)


def test_audit_trail_records_policy_method_severity_score(db, ingest, worker):
    ingest(make_call("leak", LEAK))
    drain(worker)
    a = q(db, "SELECT policy_version, method, severity, risk_score, actor FROM audit_log WHERE event_type='EVALUATION_COMMITTED'")[0]
    assert (a.policy_version, a.method, a.severity) == ("v1", "rules", "CRITICAL") and a.risk_score >= 90 and a.actor == "w-test"


# --------------------------------------------------------------------------- concurrency
def test_many_workers_never_process_a_job_twice(db, ingest, make_worker, assert_db_ok):
    n = 150
    for i in range(n):
        ingest(make_call(f"c{i}", LEAK if i % 3 == 0 else CLEAN_TURNS))
    workers = [make_worker() for _ in range(8)]
    ths = [threading.Thread(target=drain, args=(w,)) for w in workers]
    [t.start() for t in ths]
    [t.join() for t in ths]
    assert q(db, "SELECT COUNT(*) FROM evaluations")[0][0] == n
    assert q(db, "SELECT COUNT(*) FROM audit_log WHERE event_type='EVALUATION_COMMITTED'")[0][0] == n
    assert q(db, "SELECT MAX(attempts) FROM jobs")[0][0] == 1  # nothing was claimed twice
    assert q(db, "SELECT COUNT(*) FROM calls WHERE status='COMPLETED'")[0][0] == n
    assert sum(w.metrics.snapshot().get("claimed", 0) for w in workers[:1]) >= 0
    assert_db_ok()


def test_claim_is_exclusive_under_a_race(db, ingest, clock):
    ingest(make_call("only", CLEAN_TURNS))
    barrier = threading.Barrier(12)
    got = []

    def go(i):
        barrier.wait()
        got.append(claim_next(db, f"w{i}", lease_seconds=30, clock=clock))

    ths = [threading.Thread(target=go, args=(i,)) for i in range(12)]
    [t.start() for t in ths]
    [t.join() for t in ths]
    assert sum(c is not None for c in got) == 1


# --------------------------------------------------------------------------- crash recovery
def test_crashed_worker_lease_expires_and_job_is_requeued_and_completed(db, ingest, make_worker, clock, assert_db_ok):
    ingest(make_call("c1", LEAK))
    dead = claim_next(db, "dead-worker", lease_seconds=30, clock=clock)  # claims, then "crashes"
    assert dead and status(db, "c1") == "EVALUATING"
    assert claim_next(db, "other", lease_seconds=30, clock=clock) is None  # still leased: nobody else may take it
    clock.advance(31)
    w = make_worker()
    assert w.process_one() and status(db, "c1") == "COMPLETED"
    trail = [r.status_to for r in q(db, "SELECT status_to FROM audit_log WHERE call_id='c1' AND event_type='TRANSITION' ORDER BY seq")]
    assert trail == ["RECEIVED", "QUEUED", "EVALUATING", "QUEUED", "EVALUATING", "COMPLETED"]
    assert q(db, "SELECT attempts FROM jobs")[0][0] == 2
    assert_db_ok()


def test_zombie_worker_cannot_commit_after_losing_its_lease(db, ingest, make_worker, clock, policy, store, assert_db_ok):
    """Fencing: worker A stalls past its lease; B finishes the job; A's late commit must change nothing."""
    ingest(make_call("c1", LEAK))
    a = claim_next(db, "A", lease_seconds=30, clock=clock)
    clock.advance(31)
    assert make_worker().process_one()  # B reaps, re-claims, completes
    from src.evaluation.pipeline import evaluate_call
    from src.evaluation.rule_engine import RuleEngine
    from src.ingestion.models import parse_payload
    import json

    turns = parse_payload(json.loads(a.payload_json), policy.limits).turns
    stale = evaluate_call(turns, RuleEngine(policy), policy)
    before = q(db, "SELECT COUNT(*) FROM evaluations")[0][0], q(db, "SELECT COUNT(*) FROM audit_log")[0][0]
    with pytest.raises(LeaseLost):
        complete(db, a, stale, lookup=store.get, clock=clock)
    assert (q(db, "SELECT COUNT(*) FROM evaluations")[0][0], q(db, "SELECT COUNT(*) FROM audit_log")[0][0]) == before
    assert fail_job(db, a, "late", retryable=True, clock=clock) == "LEASE_LOST"
    assert_db_ok()


def test_poison_job_fails_closed_after_max_attempts_then_admin_reprocess(db, ingest, make_worker, clock, assert_db_ok):
    ingest(make_call("poison", CLEAN_TURNS))
    for _ in range(3):  # three workers claim it and crash every time
        assert claim_next(db, "crasher", lease_seconds=30, clock=clock)
        clock.advance(31)
        reap_expired(db, clock)
    assert status(db, "poison") == "FAILED"
    err = q(db, "SELECT last_error FROM jobs")[0][0]
    assert "lease expired" in err and "3 attempts" in err
    assert q(db, "SELECT COUNT(*) FROM evaluations")[0][0] == 0  # FAILED never carries a verdict
    assert_db_ok()
    assert requeue_failed(db, ["poison"], clock=clock) == 1
    assert make_worker().process_one()
    assert status(db, "poison") == "COMPLETED"
    assert_db_ok()


def test_reprocess_never_touches_evaluated_calls(db, ingest, worker, clock):
    ingest(make_call("done", CLEAN_TURNS))
    drain(worker)
    assert requeue_failed(db, None, clock=clock) == 0
    assert status(db, "done") == "COMPLETED"


# --------------------------------------------------------------------------- evaluation errors
def test_evaluation_crash_retries_then_fails_closed(db, ingest, make_worker, clock, monkeypatch, assert_db_ok):
    ingest(make_call("c1", CLEAN_TURNS))
    w = make_worker()
    monkeypatch.setattr(Worker, "_evaluate", lambda self, claim: (_ for _ in ()).throw(ValueError("detector bug")))
    outcomes = []
    for _ in range(5):
        outcomes.append(w.process_one())
        clock.advance(10)  # beyond the retry backoff
    assert status(db, "c1") == "FAILED" and outcomes[:3] == [True, True, True] and outcomes[3:] == [False, False]
    assert "detector bug" in q(db, "SELECT last_error FROM jobs")[0][0]
    assert q(db, "SELECT COUNT(*) FROM evaluations")[0][0] == 0
    assert_db_ok()


def test_retry_backoff_delays_reclaim(db, ingest, store, clock, settings, monkeypatch):
    s = replace(settings, retry_backoff=5.0)
    w = Worker(db, store, s, worker_id="w", clock=clock)
    ingest(make_call("c1", CLEAN_TURNS))
    monkeypatch.setattr(Worker, "_evaluate", lambda self, claim: (_ for _ in ()).throw(ValueError("transient")))
    assert w.process_one() and status(db, "c1") == "QUEUED"
    assert claim_next(db, "x", lease_seconds=30, clock=clock) is None  # not yet available
    clock.advance(6)
    assert claim_next(db, "x", lease_seconds=30, clock=clock) is not None


# --------------------------------------------------------------------------- atomic completion
@pytest.mark.parametrize("point", ["after_audit", "after_evaluation", "after_violations"])
def test_failure_inside_completion_commits_nothing(db, ingest, make_worker, clock, point, assert_db_ok):
    ingest(make_call("c1", LEAK))

    def fault(p):
        if p == point:
            raise RuntimeError(f"disk error at {p}")

    w = make_worker(fault=fault)
    assert w.process_one()
    assert w.metrics.snapshot()["commit_errors"] == 1
    # nothing half-written: no evaluation, no violations, no EVALUATION_COMMITTED audit row
    assert q(db, "SELECT COUNT(*) FROM evaluations")[0][0] == 0
    assert q(db, "SELECT COUNT(*) FROM violations")[0][0] == 0
    assert q(db, "SELECT COUNT(*) FROM audit_log WHERE event_type='EVALUATION_COMMITTED'")[0][0] == 0
    assert status(db, "c1") == "QUEUED"  # released for retry, never stuck half-way
    assert_db_ok()
    clean_worker = make_worker()
    assert clean_worker.process_one() and status(db, "c1") == "COMPLETED"
    assert q(db, "SELECT COUNT(*) FROM evaluations")[0][0] == 1
    assert_db_ok()


def test_db_error_even_during_release_is_recovered_by_lease_expiry(db, ingest, make_worker, clock, monkeypatch, assert_db_ok):
    ingest(make_call("c1", LEAK))
    import src.workers.worker as wmod

    def boom(*a, **k):
        raise RuntimeError("db unreachable")

    w = make_worker(fault=lambda p: (_ for _ in ()).throw(RuntimeError("commit failed")) if p == "after_audit" else None)
    monkeypatch.setattr(wmod, "fail_job", boom)
    assert w.process_one()
    assert w.metrics.snapshot()["release_failed"] == 1
    assert status(db, "c1") == "EVALUATING"  # stranded, but leased: invariants still hold
    assert_db_ok()
    monkeypatch.undo()
    clock.advance(31)
    assert make_worker().process_one() and status(db, "c1") == "COMPLETED"
    assert_db_ok()


def test_invariant_gate_blocks_an_incoherent_result_and_fails_closed(db, ingest, make_worker, store, policy, clock, monkeypatch, assert_db_ok):
    """If the pipeline ever produced an inconsistent verdict, the pre-commit gate must roll it back."""
    ingest(make_call("c1", LEAK))
    import src.workers.worker as wmod

    real = wmod.evaluate_call

    def corrupt(*a, **k):
        r = real(*a, **k)
        return replace(r, score=10.0)  # critical findings present but score below the floor

    monkeypatch.setattr(wmod, "evaluate_call", corrupt)
    w = make_worker()
    assert w.process_one()
    assert w.metrics.snapshot()["invariant_breach"] == 1
    assert status(db, "c1") == "FAILED"
    assert q(db, "SELECT COUNT(*) FROM evaluations")[0][0] == 0 and q(db, "SELECT COUNT(*) FROM violations")[0][0] == 0
    ev = q(db, "SELECT error FROM audit_log WHERE event_type='INVARIANT_VIOLATION'")
    assert ev and "INV-08" in ev[0][0] + str(q(db, "SELECT details_json FROM audit_log WHERE event_type='INVARIANT_VIOLATION'"))
    assert "invariant violation" in q(db, "SELECT last_error FROM jobs")[0][0]
    assert_db_ok()


def test_db_constraint_refuses_degraded_result_without_a_review_reason(db, ingest, make_worker, clock, monkeypatch, assert_db_ok):
    """First line of defence for INV-09: a degraded evaluation with no review_reason cannot even be inserted
    (CHECK constraint), so it can never reach COMPLETED. The checker-level INV-09 tests are in tests/invariants."""
    ingest(make_call("c1", CLEAN_TURNS))
    import src.workers.worker as wmod
    import src.workers.queue as qmod

    real_complete = qmod.complete

    def forced(db_, claim, result, **kw):
        bad = replace(result, degraded=True, review_reason=None)  # flags and reason disagree
        return real_complete(db_, claim, bad, **kw)

    monkeypatch.setattr(wmod, "complete", forced)
    w = make_worker()
    w.process_one()
    assert status(db, "c1") in ("QUEUED", "FAILED")  # CHECK constraint / gate refused it
    assert q(db, "SELECT COUNT(*) FROM evaluations")[0][0] == 0
    assert_db_ok()


# --------------------------------------------------------------------------- semantic degradation
def test_llm_timeout_ends_in_needs_review_with_rule_findings_kept(db, ingest, store, settings, clock, assert_db_ok):
    ingest(make_call("c1", LEAK))
    ev = LLMEvaluator(FakeLLMClient([TimeoutError("slow")]), retries=1)
    w = Worker(db, store, settings, worker_id="w", semantic=[ev], clock=clock)
    assert w.process_one()
    assert status(db, "c1") == "NEEDS_REVIEW"
    e = q(db, "SELECT degraded, severity, score, review_reason, method, n_critical_det FROM evaluations")[0]
    assert e.degraded == 1 and e.severity == "CRITICAL" and e.score >= 90 and e.n_critical_det >= 1
    assert "unavailable" in e.review_reason and "degraded" in e.method
    assert q(db, "SELECT COUNT(*) FROM violations")[0][0] >= 2  # critical findings are never lost
    assert_db_ok()


def test_llm_ok_completes_and_llm_conflict_needs_review(db, ingest, store, settings, clock, assert_db_ok):
    ingest(make_call("agree", CLEAN_TURNS))
    ingest(make_call("conflict", LEAK))
    absent = llm_json([{"category": "PAYMENT_CARD_EXPOSURE", "violation": False, "confidence": 0.99, "rationale": "x"}])
    ev = LLMEvaluator(FakeLLMClient([llm_json([]), absent]), retries=0)
    w = Worker(db, store, settings, worker_id="w", semantic=[ev], clock=clock)
    drain(w)
    assert status(db, "agree") == "COMPLETED" and status(db, "conflict") == "NEEDS_REVIEW"
    assert_db_ok()


# --------------------------------------------------------------------------- policy hot-swap
def test_policy_change_applies_to_new_calls_and_old_verdicts_keep_their_version(db, ingest, store, worker, policy, assert_db_ok):
    import json

    store.ttl = 0.0
    ingest(make_call("old", LEAK))
    drain(worker)
    d = json.loads(policy.canonical_json())
    d["version"] = "v2"
    d["categories"]["PAYMENT_CARD_EXPOSURE"]["enabled"] = False
    store.activate(policy_from_dict(d))
    ingest(make_call("new", LEAK))
    drain(worker)
    ver = dict(q(db, "SELECT c.call_id, e.policy_version FROM calls c JOIN evaluations e ON e.call_pk=c.id"))
    assert ver == {"old": "v1", "new": "v2"}
    cats = {r[0] for r in q(db, "SELECT v.category FROM violations v JOIN calls c ON c.id=v.call_pk WHERE c.call_id='new'")}
    assert "PAYMENT_CARD_EXPOSURE" not in cats and "CREDENTIAL_DISCLOSURE" in cats
    assert_db_ok()


def test_severity_threshold_change_is_reflected_in_new_verdicts(db, ingest, store, worker, policy):
    import json

    store.ttl = 0.0
    d = json.loads(policy.canonical_json())
    d["version"] = "v-weights"
    d["categories"]["UNSUPPORTED_CLAIM"]["weight"] = 0.1
    store.activate(policy_from_dict(d))
    ingest(make_call("c", CLEAN_TURNS + [("agent", "This fund gives guaranteed returns of 18 percent.")]))
    drain(worker)
    assert q(db, "SELECT score FROM evaluations")[0][0] < 15
