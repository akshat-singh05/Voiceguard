"""One enforcement test (the DB refuses it) and one detection test (the checker finds it after someone
tampers with the DB file directly) per invariant INV-01 .. INV-10.

`tamper()` opens a raw sqlite3 connection with FK and CHECK enforcement off, which models a corrupted file,
a buggy migration or an operator with shell access: exactly what the second line of defence is for.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DatabaseError, IntegrityError

from src.invariants.checker import verify_call, verify_database
from tests.conftest import CLEAN_TURNS, drain, make_call

LEAK = CLEAN_TURNS + [("agent", "Your card number is 4111 1111 1111 1111 and your OTP is 482913.")]


@contextmanager
def tamper(db, drop=()):
    con = sqlite3.connect(db.path, isolation_level=None)
    con.execute("PRAGMA foreign_keys=OFF")
    con.execute("PRAGMA ignore_check_constraints=ON")
    for t in drop:
        con.execute(f"DROP TRIGGER IF EXISTS {t}")
    try:
        yield con
    finally:
        con.close()


@pytest.fixture
def healthy(db, ingest, worker):
    for i in range(3):
        ingest(make_call(f"clean{i}", CLEAN_TURNS))
        ingest(make_call(f"leak{i}", LEAK))
    drain(worker)
    ingest(make_call("pending", CLEAN_TURNS))  # one call left QUEUED
    assert verify_database(db).ok
    return db


def failing(db):
    return {f.invariant for f in verify_database(db).failures}


def one(db, sql):
    with db.read() as c:
        return c.execute(text(sql)).scalar_one()


def pk(db, call_id):
    return one(db, f"SELECT id FROM calls WHERE call_id='{call_id}'")


# --------------------------------------------------------------------------- INV-01
def test_inv01_enforced_unique_and_nonempty(healthy):
    with pytest.raises(IntegrityError):
        with healthy.write() as c:
            c.exec_driver_sql(
                "INSERT INTO calls(call_id,agent_id,payload_json,payload_hash,n_turns,ingested_at,status) "
                "VALUES('clean0','a','{}',?, 1,'t','QUEUED')", ("0" * 64,))
    with pytest.raises(IntegrityError):
        with healthy.write() as c:
            c.exec_driver_sql(
                "INSERT INTO calls(call_id,agent_id,payload_json,payload_hash,n_turns,ingested_at,status) "
                "VALUES('','a','{}',?, 1,'t','QUEUED')", ("0" * 64,))


def test_inv01_checker_detects_empty_id(healthy):
    with tamper(healthy) as con:
        con.execute("INSERT INTO calls(call_id,agent_id,payload_json,payload_hash,n_turns,ingested_at,status) "
                    "VALUES('','a','{}',?,1,'t','QUEUED')", ("0" * 64,))
    assert "INV-01" in failing(healthy)


# --------------------------------------------------------------------------- INV-02
@pytest.mark.parametrize("col", ["payload_json", "payload_hash", "call_id", "agent_id"])
def test_inv02_enforced_payload_immutable(healthy, col):
    with pytest.raises(DatabaseError, match="immutable"):
        with healthy.write() as c:
            c.exec_driver_sql(f"UPDATE calls SET {col}='tampered'")


def test_inv02_enforced_calls_never_deleted(healthy):
    with pytest.raises(DatabaseError, match="never deleted"):
        with healthy.write() as c:
            c.exec_driver_sql("DELETE FROM calls")


def test_inv02_checker_detects_payload_tampering(healthy):
    with tamper(healthy, drop=["calls_payload_immutable"]) as con:
        con.execute("UPDATE calls SET payload_json='{\"call_id\":\"clean0\",\"x\":1}' WHERE call_id='clean0'")
    f = [x for x in verify_database(healthy).failures if x.invariant == "INV-02"]
    assert f and f[0].call_id == "clean0"


def test_inv02_checker_detects_missing_trigger(healthy):
    with tamper(healthy, drop=["calls_payload_immutable"]):
        pass
    assert "INV-02" in failing(healthy)


# --------------------------------------------------------------------------- INV-03
def test_inv03_enforced_one_job_per_call_and_fk(healthy):
    cpk = pk(healthy, "clean0")
    with pytest.raises(IntegrityError):
        with healthy.write() as c:
            c.exec_driver_sql("INSERT INTO jobs(call_pk,status,max_attempts,available_at,created_at,updated_at) "
                              f"VALUES({cpk},'PENDING',3,0,0,0)")
    with pytest.raises(IntegrityError):
        with healthy.write() as c:
            c.exec_driver_sql("INSERT INTO jobs(call_pk,status,max_attempts,available_at,created_at,updated_at) "
                              "VALUES(99999,'PENDING',3,0,0,0)")


def test_inv03_checker_detects_call_without_job(healthy):
    with tamper(healthy) as con:
        con.execute("DELETE FROM jobs WHERE call_pk=?", (pk(healthy, "pending"),))
    assert "INV-03" in failing(healthy)


def test_inv03_checker_detects_call_resting_in_received(healthy):
    with tamper(healthy) as con:
        con.execute("UPDATE calls SET status='RECEIVED' WHERE call_id='pending'")
    assert "INV-03" in failing(healthy)


# --------------------------------------------------------------------------- INV-04
def test_inv04_enforced_status_domain(healthy):
    with pytest.raises(IntegrityError):
        with healthy.write() as c:
            c.exec_driver_sql("UPDATE calls SET status='ARCHIVED'")


def test_inv04_checker_detects_illegal_transition_in_trail(healthy):
    with tamper(healthy) as con:
        con.execute("INSERT INTO audit_log(ts,ts_iso,event_type,call_pk,call_id,status_from,status_to) "
                    "VALUES(1,'t','TRANSITION',?,'pending','QUEUED','COMPLETED')", (pk(healthy, "pending"),))
        con.execute("UPDATE calls SET status='COMPLETED' WHERE call_id='pending'")
    assert "INV-04" in failing(healthy)


def test_inv04_checker_detects_status_changed_without_audit(healthy):
    with tamper(healthy) as con:
        con.execute("UPDATE calls SET status='FAILED' WHERE call_id='pending'")
    msgs = [str(f) for f in verify_database(healthy).failures if f.invariant == "INV-04"]
    assert any("last audited state" in m for m in msgs)


# --------------------------------------------------------------------------- INV-05
def test_inv05_enforced_lease_columns_consistent(healthy):
    with pytest.raises(IntegrityError):
        with healthy.write() as c:
            c.exec_driver_sql("UPDATE jobs SET status='LEASED' WHERE status='PENDING'")  # no owner/token/expiry
    with pytest.raises(IntegrityError):
        with healthy.write() as c:
            c.exec_driver_sql("UPDATE jobs SET lease_owner='w' WHERE status='DONE'")  # stale lease on a finished job


def test_inv05_checker_detects_call_job_status_disagreement(healthy):
    with tamper(healthy) as con:
        con.execute("UPDATE jobs SET status='DONE' WHERE call_pk=?", (pk(healthy, "pending"),))
    assert "INV-05" in failing(healthy)


# --------------------------------------------------------------------------- INV-06
def test_inv06_enforced_one_evaluation_per_call(healthy):
    cpk = pk(healthy, "clean0")
    with pytest.raises(IntegrityError):
        with healthy.write() as c:
            c.exec_driver_sql(
                "INSERT INTO evaluations(call_pk,audit_id,policy_version,policy_hash,method,score,severity,n_findings,"
                "n_critical_det,degraded,conflict,uncertain,created_at) "
                f"SELECT call_pk,audit_id,policy_version,policy_hash,method,score,severity,n_findings,n_critical_det,"
                f"degraded,conflict,uncertain,created_at FROM evaluations WHERE call_pk={cpk}")


def test_inv06_checker_detects_missing_evaluation(healthy):
    with tamper(healthy, drop=["evaluations_no_delete", "violations_no_delete"]) as con:
        con.execute("DELETE FROM violations WHERE call_pk=?", (pk(healthy, "leak0"),))
        con.execute("DELETE FROM evaluations WHERE call_pk=?", (pk(healthy, "leak0"),))
    assert "INV-06" in failing(healthy)


def test_inv06_checker_detects_evaluation_on_unevaluated_call(healthy):
    with tamper(healthy) as con:
        con.execute(
            "INSERT INTO evaluations(call_pk,audit_id,policy_version,policy_hash,method,score,severity,n_findings,"
            "n_critical_det,degraded,conflict,uncertain,created_at) SELECT ?,audit_id,policy_version,policy_hash,method,"
            "0,'NONE',0,0,0,0,0,created_at FROM evaluations LIMIT 1", (pk(healthy, "pending"),))
    assert "INV-06" in failing(healthy)


# --------------------------------------------------------------------------- INV-07
def test_inv07_enforced_score_bounds_and_severity_domain(healthy):
    with pytest.raises(IntegrityError):
        with healthy.write() as c:
            c.exec_driver_sql("UPDATE evaluations SET score=101")  # also blocked by immutability trigger first
    with pytest.raises((IntegrityError, DatabaseError)):
        with healthy.write() as c:
            c.exec_driver_sql("UPDATE evaluations SET severity='EXTREME'")


def test_inv07_checker_detects_out_of_range_score(healthy):
    with tamper(healthy, drop=["evaluations_no_update"]) as con:
        con.execute("UPDATE evaluations SET score=150 WHERE call_pk=?", (pk(healthy, "clean0"),))
    assert "INV-07" in failing(healthy)


def test_inv07_checker_detects_severity_below_findings(healthy):
    with tamper(healthy, drop=["evaluations_no_update"]) as con:
        con.execute("UPDATE evaluations SET severity='LOW' WHERE call_pk=?", (pk(healthy, "leak1"),))
    assert "INV-07" in failing(healthy)


# --------------------------------------------------------------------------- INV-08
def test_inv08_checker_detects_dropped_finding(healthy):
    with tamper(healthy, drop=["violations_no_delete"]) as con:
        con.execute("DELETE FROM violations WHERE id=(SELECT MIN(id) FROM violations WHERE call_pk=?)", (pk(healthy, "leak0"),))
    assert "INV-08" in failing(healthy)


def test_inv08_checker_detects_critical_below_floor(healthy):
    with tamper(healthy, drop=["evaluations_no_update"]) as con:
        con.execute("UPDATE evaluations SET score=40 WHERE call_pk=?", (pk(healthy, "leak0"),))
    assert "INV-08" in failing(healthy)


def test_inv08_checker_detects_critical_severity_lowered_to_high(healthy):
    with tamper(healthy, drop=["violations_no_update"]) as con:
        con.execute("UPDATE violations SET severity='HIGH' WHERE call_pk=? AND severity='CRITICAL'", (pk(healthy, "leak2"),))
    assert "INV-08" in failing(healthy)


# --------------------------------------------------------------------------- INV-09
def test_inv09_enforced_flags_require_a_reason(healthy):
    cpk = pk(healthy, "pending")
    with pytest.raises(IntegrityError):
        with healthy.write() as c:
            c.exec_driver_sql(
                "INSERT INTO evaluations(call_pk,audit_id,policy_version,policy_hash,method,score,severity,n_findings,"
                "n_critical_det,degraded,conflict,uncertain,created_at) "
                f"VALUES({cpk},1,'v1','{'0' * 64}','rules',0,'NONE',0,0,1,0,0,0)")  # degraded, no review_reason


def test_inv09_checker_detects_completed_but_degraded(healthy):
    with tamper(healthy, drop=["evaluations_no_update"]) as con:
        con.execute("UPDATE evaluations SET degraded=1, review_reason='forced' WHERE call_pk=?", (pk(healthy, "clean1"),))
    assert "INV-09" in failing(healthy)


def test_inv09_checker_detects_needs_review_without_reason(healthy):
    with tamper(healthy) as con:
        con.execute("UPDATE calls SET status='NEEDS_REVIEW' WHERE call_id='clean2'")
        con.execute("UPDATE jobs SET status='DONE' WHERE call_pk=?", (pk(healthy, "clean2"),))
    assert "INV-09" in failing(healthy)


def test_inv09_checker_detects_failed_without_error(healthy):
    with tamper(healthy) as con:
        con.execute("UPDATE calls SET status='FAILED' WHERE call_id='pending'")
        con.execute("UPDATE jobs SET status='FAILED', last_error=NULL WHERE call_pk=?", (pk(healthy, "pending"),))
    assert "INV-09" in failing(healthy)


# --------------------------------------------------------------------------- INV-10
@pytest.mark.parametrize("sql,msg", [
    ("UPDATE audit_log SET actor='x'", "append-only"),
    ("DELETE FROM audit_log", "append-only"),
    ("UPDATE evaluations SET score=1", "immutable"),
    ("DELETE FROM evaluations", "immutable"),
    ("UPDATE violations SET severity='LOW'", "immutable"),
    ("DELETE FROM violations", "immutable"),
])
def test_inv10_enforced_append_only_and_immutable(healthy, sql, msg):
    with pytest.raises(DatabaseError, match=msg):
        with healthy.write() as c:
            c.exec_driver_sql(sql)


def test_inv10_checker_detects_deleted_audit_row(healthy):
    with tamper(healthy, drop=["audit_no_delete"]) as con:
        con.execute("DELETE FROM audit_log WHERE seq=(SELECT MIN(seq) + 3 FROM audit_log)")
    assert "INV-10" in failing(healthy)


def test_inv10_checker_detects_violation_linked_to_wrong_audit_row(healthy):
    with tamper(healthy, drop=["violations_no_update"]) as con:
        other = con.execute("SELECT audit_id FROM evaluations WHERE call_pk=?", (pk(healthy, "clean0"),)).fetchone()[0]
        con.execute("UPDATE violations SET audit_id=? WHERE call_pk=?", (other, pk(healthy, "leak0")))
    assert "INV-10" in failing(healthy)


def test_inv10_checker_detects_missing_append_only_trigger(healthy):
    with tamper(healthy, drop=["audit_no_update"]):
        pass
    assert "INV-10" in failing(healthy)


# --------------------------------------------------------------------------- checker behaviour
def test_scoped_gate_agrees_with_full_scan_on_a_healthy_db(healthy):
    with healthy.read() as c:
        assert verify_call(c, pk(healthy, "leak0")) == []
        assert verify_call(c, pk(healthy, "pending")) == []


def test_scoped_gate_sees_the_same_corruption_as_the_full_scan(healthy):
    with tamper(healthy, drop=["evaluations_no_update"]) as con:
        con.execute("UPDATE evaluations SET score=10 WHERE call_pk=?", (pk(healthy, "leak0"),))
    with healthy.read() as c:
        assert {f.invariant for f in verify_call(c, pk(healthy, "leak0"))} >= {"INV-08"}
        assert verify_call(c, pk(healthy, "clean0")) == []  # other calls unaffected


def test_report_summary_shape(healthy):
    with tamper(healthy, drop=["audit_no_delete"]) as con:
        con.execute("DELETE FROM audit_log WHERE seq=(SELECT MIN(seq)+2 FROM audit_log)")
    s = verify_database(healthy).summary()
    assert s["ok"] is False and "INV-10" in s["violations_by_invariant"] and s["examples"]
