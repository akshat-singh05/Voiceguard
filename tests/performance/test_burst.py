"""Performance *sanity* tests (not benchmarks; see benchmarks/ for measured numbers). Thresholds are deliberately
loose (>10x slack over what a laptop does) so they only fail on a real regression such as an accidental O(n^2)."""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import text

from src.evaluation.rule_engine import RuleEngine
from src.ingestion import ingest_one
from src.ingestion.models import parse_payload
from src.synth.generator import generate_many
from src.workers.worker import build_pool

pytestmark = pytest.mark.performance


def test_rule_engine_per_call_latency_is_milliseconds(policy):
    engine = RuleEngine(policy)
    calls = [parse_payload(rec, policy.limits).turns for rec, _ in generate_many(300, seed=3, pool="A")]
    t0 = time.perf_counter()
    for turns in calls:
        engine.evaluate(turns)
    per_call_ms = (time.perf_counter() - t0) / len(calls) * 1000
    assert per_call_ms < 50, f"{per_call_ms:.2f} ms/call"


def test_burst_ingest_from_many_threads_then_drain_with_workers(db, store, settings, policy, assert_db_ok):
    n = 400
    recs = [r for r, _ in generate_many(n, seed=5, pool="B", prefix="burst")]
    start = threading.Barrier(8)

    def producer(chunk):
        start.wait()
        return [ingest_one(db, r, policy=policy).outcome for r in chunk]

    t0 = time.perf_counter()
    with ThreadPoolExecutor(8) as ex:
        outcomes = [o for part in ex.map(producer, [recs[i::8] for i in range(8)]) for o in part]
    ingest_s = time.perf_counter() - t0
    assert outcomes.count("CREATED") == n and ingest_s < 60

    pool, metrics = build_pool(db, store, settings, n_workers=4)
    t1 = time.perf_counter()
    pool.start()
    assert pool.drain(db, timeout=120)
    pool.stop()
    drain_s = time.perf_counter() - t1
    with db.read() as c:
        done = c.execute(text("SELECT COUNT(*) FROM calls WHERE status='COMPLETED'")).scalar_one()
        evals = c.execute(text("SELECT COUNT(*) FROM evaluations")).scalar_one()
        max_attempts = c.execute(text("SELECT MAX(attempts) FROM jobs")).scalar_one()
    assert done == evals == n and max_attempts == 1  # nothing lost, nothing evaluated twice
    assert drain_s < 120 and n / drain_s > 5  # > 5 calls/s is ~5x the 1.16/s the 100k/day target needs
    assert_db_ok()


def test_duplicate_storm_does_not_grow_the_database(db, policy):
    rec = next(generate_many(1, seed=9, pool="A", prefix="storm"))[0]
    assert ingest_one(db, rec, policy=policy).outcome == "CREATED"

    def dup(_):
        return ingest_one(db, rec, policy=policy).outcome

    with ThreadPoolExecutor(16) as ex:
        outcomes = list(ex.map(dup, range(400)))
    assert set(outcomes) == {"DUPLICATE"}
    with db.read() as c:
        assert c.execute(text("SELECT COUNT(*) FROM audit_log")).scalar_one() == 2  # RECEIVED + QUEUED, nothing per duplicate
