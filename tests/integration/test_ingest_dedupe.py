"""Ingestion: atomicity, idempotency, conflicts, rejection - including real thread races."""

from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import text

from src.ingestion import CONFLICT, CREATED, DUPLICATE, REJECTED, ingest_one
from src.ingestion.jsonl import ingest_jsonl
from tests.conftest import CLEAN_TURNS, drain, make_call


def counts(db):
    with db.read() as c:
        return {t: c.execute(text(f"SELECT COUNT(*) FROM {t}")).scalar_one()
                for t in ("calls", "jobs", "evaluations", "audit_log", "rejected_records")}


def test_created_call_has_job_and_audited_transitions(db, ingest):
    r = ingest(make_call("c1", CLEAN_TURNS))
    assert r.outcome == CREATED and r.http_status == 201
    with db.read() as c:
        assert c.execute(text("SELECT status FROM calls")).scalar_one() == "QUEUED"
        assert c.execute(text("SELECT status FROM jobs")).scalar_one() == "PENDING"
        trail = [tuple(x) for x in c.execute(text("SELECT status_from, status_to FROM audit_log ORDER BY seq"))]
    assert trail == [(None, "RECEIVED"), ("RECEIVED", "QUEUED")]


def test_identical_resubmission_is_an_idempotent_noop(db, ingest):
    p = make_call("c1", CLEAN_TURNS)
    ingest(p)
    before = counts(db)
    r = ingest(p)
    assert r.outcome == DUPLICATE and r.http_status == 200
    assert counts(db) == before  # nothing written, not even audit


def test_key_order_and_whitespace_do_not_defeat_idempotency(db, ingest):
    p = make_call("c1", CLEAN_TURNS)
    ingest(p)
    reordered = json.loads(json.dumps(p, sort_keys=True))
    raw_text = json.dumps(reordered, indent=4)
    assert ingest(raw_text).outcome == DUPLICATE
    assert counts(db)["calls"] == 1


def test_same_id_different_payload_is_409_with_audit_and_original_untouched(db, ingest):
    ingest(make_call("c1", CLEAN_TURNS))
    with db.read() as c:
        h0 = c.execute(text("SELECT payload_hash FROM calls")).scalar_one()
    r = ingest(make_call("c1", CLEAN_TURNS + [("agent", "extra")]))
    assert r.outcome == CONFLICT and r.http_status == 409 and r.code == "payload_conflict"
    with db.read() as c:
        assert c.execute(text("SELECT payload_hash FROM calls")).scalar_one() == h0
        assert c.execute(text("SELECT COUNT(*) FROM calls")).scalar_one() == 1
        ev = c.execute(text("SELECT event_type, error FROM audit_log WHERE event_type='CONFLICT_REJECTED'")).all()
    assert len(ev) == 1 and "different payload" in ev[0].error


def test_invalid_records_are_recorded_not_raised(db, ingest):
    results = [ingest(x) for x in ("{not json", {"call_id": "x"}, {"call_id": "y", "transcript": []}, 12345, None, b"\xff\xfe")]
    assert all(r.outcome == REJECTED and r.http_status == 422 for r in results)
    c = counts(db)
    assert c["rejected_records"] == len(results) and c["calls"] == 0 and c["jobs"] == 0
    with db.read() as conn:
        rows = conn.execute(text("SELECT code FROM rejected_records")).scalars().all()
    assert {"invalid_json", "missing_transcript", "empty_transcript", "not_an_object"} <= set(rows)


def test_rejected_excerpt_never_stores_long_digit_runs(db, ingest):
    ingest('{"call_id":"z","note":"card 4111 1111 1111 1111"')  # truncated JSON containing a card number
    with db.read() as c:
        ex = c.execute(text("SELECT raw_excerpt FROM rejected_records")).scalar_one()
    assert "4111" not in ex


def test_oversized_payload_rejected(db, ingest, policy):
    big = json.dumps(make_call("big", [("agent", "x" * 20000)] * 80))
    assert len(big) > policy.limits.max_payload_bytes
    assert ingest(big).code == "payload_too_large"


def test_sql_metacharacters_in_ids_are_just_data(db, ingest):
    evil = "x'); DROP TABLE calls;--"
    assert ingest(make_call(evil, CLEAN_TURNS)).outcome == CREATED
    with db.read() as c:
        assert c.execute(text("SELECT call_id FROM calls")).scalar_one() == evil


def test_ingest_is_atomic_when_a_later_step_fails(db, policy, clock, monkeypatch):
    """INV-03: the call insert must roll back if job insert / QUEUED transition fails."""
    import src.ingestion.service as svc

    def boom(*a, **k):
        raise RuntimeError("disk full")

    monkeypatch.setattr(svc, "transition_call", boom)
    with pytest.raises(RuntimeError):
        ingest_one(db, make_call("c1", CLEAN_TURNS), policy=policy, clock=clock)
    assert counts(db) == {"calls": 0, "jobs": 0, "evaluations": 0, "audit_log": 0, "rejected_records": 0}


def test_batch_with_bad_records_processes_the_rest(db, ingest):
    batch = [make_call(f"c{i}", CLEAN_TURNS) for i in range(5)] + ["junk", {"call_id": "bad"}]
    outs = [ingest(b).outcome for b in batch]
    assert outs.count(CREATED) == 5 and outs.count(REJECTED) == 2


def test_jsonl_entrypoint_counts_and_survives_bad_lines(db, policy, tmp_path):
    f = tmp_path / "d.jsonl"
    lines = [json.dumps(make_call(f"c{i}", CLEAN_TURNS)) for i in range(3)]
    lines += ["{broken", json.dumps(make_call("c0", CLEAN_TURNS)), json.dumps(make_call("c0", CLEAN_TURNS + [("agent", "z")])), ""]
    f.write_text("\n".join(lines), encoding="utf-8")
    cnt, bad = ingest_jsonl(db, f, policy=policy)
    assert cnt[CREATED] == 3 and cnt[REJECTED] == 1 and cnt[DUPLICATE] == 1 and cnt[CONFLICT] == 1


# --------------------------------------------------------------------------- concurrency
@pytest.mark.parametrize("n_threads", [16, 48])
def test_concurrent_duplicate_submissions_create_exactly_one_call(db, policy, clock, worker, assert_db_ok, n_threads):
    payload = make_call("race", CLEAN_TURNS)
    start = threading.Barrier(n_threads)

    def submit(_):
        start.wait()
        return ingest_one(db, payload, policy=policy, clock=clock).outcome

    with ThreadPoolExecutor(n_threads) as ex:
        outcomes = list(ex.map(submit, range(n_threads)))
    assert outcomes.count(CREATED) == 1 and outcomes.count(DUPLICATE) == n_threads - 1
    c = counts(db)
    assert c["calls"] == 1 and c["jobs"] == 1
    drain(worker)
    c = counts(db)
    assert c["evaluations"] == 1
    assert_db_ok()


def test_concurrent_conflicting_payloads_store_exactly_one_version(db, policy, clock):
    variants = [make_call("race", CLEAN_TURNS + [("agent", f"variant {i}")]) for i in range(8)]
    start = threading.Barrier(len(variants) * 2)

    def submit(p):
        start.wait()
        return ingest_one(db, p, policy=policy, clock=clock).outcome

    with ThreadPoolExecutor(len(variants) * 2) as ex:
        outcomes = list(ex.map(submit, variants * 2))
    assert outcomes.count(CREATED) == 1
    assert set(outcomes) <= {CREATED, DUPLICATE, CONFLICT}
    assert counts(db)["calls"] == 1
    with db.read() as c:
        n_conflict_audits = c.execute(text("SELECT COUNT(*) FROM audit_log WHERE event_type='CONFLICT_REJECTED'")).scalar_one()
    assert n_conflict_audits == outcomes.count(CONFLICT)


def test_concurrent_distinct_ingest_loses_nothing(db, policy, clock):
    n = 200

    def submit(i):
        return ingest_one(db, make_call(f"c{i}", CLEAN_TURNS), policy=policy, clock=clock).outcome

    with ThreadPoolExecutor(16) as ex:
        outcomes = list(ex.map(submit, range(n)))
    assert outcomes.count(CREATED) == n
    c = counts(db)
    assert c["calls"] == n and c["jobs"] == n and c["audit_log"] == 2 * n
