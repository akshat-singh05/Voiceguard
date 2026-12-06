from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from src.api.app import create_app
from src.config import Settings
from src.workers.worker import Worker
from tests.conftest import CLEAN_TURNS, make_call

LEAK = CLEAN_TURNS + [("agent", "Your card number is 4111 1111 1111 1111 and your OTP is 482913.")]
KEY = "test-admin-key"


@pytest.fixture
def client(tmp_path):
    s = Settings(db_path=str(tmp_path / "api.db"), workers=0, admin_key=KEY, retry_backoff=0.0)
    with TestClient(create_app(s, start_workers=False)) as c:
        yield c


def process_all(client):
    st = client.app.state
    w = Worker(st.db, st.store, st.settings, worker_id="t")
    while w.process_one():
        pass


def post(client, payload, path="/api/v1/calls/ingest"):
    return client.post(path, content=json.dumps(payload), headers={"content-type": "application/json"})


def test_ingest_status_codes(client):
    p = make_call("a1", CLEAN_TURNS)
    assert post(client, p).status_code == 201
    r = post(client, p)
    assert r.status_code == 200 and r.json()["outcome"] == "DUPLICATE"
    r = post(client, make_call("a1", CLEAN_TURNS + [("agent", "x")]))
    assert r.status_code == 409 and r.json()["code"] == "payload_conflict"
    assert client.post("/api/v1/calls/ingest", content="{nope").status_code == 422
    assert post(client, {"call_id": "z"}).status_code == 422


def test_batch_never_fails_whole_on_bad_items(client):
    items = [make_call("b1", CLEAN_TURNS), "junk", {"call_id": "b2"}, make_call("b1", CLEAN_TURNS), make_call("b3", LEAK)]
    r = post(client, {"calls": items}, "/api/v1/calls/batch")
    assert r.status_code == 200
    assert r.json()["summary"] == {"CREATED": 2, "REJECTED": 2, "DUPLICATE": 1}
    assert post(client, [], "/api/v1/calls/batch").json()["received"] == 0
    assert client.post("/api/v1/calls/batch", content='"str"').status_code == 422


def test_full_flow_query_endpoints(client):
    post(client, make_call("clean", CLEAN_TURNS, agent_id="ag1"))
    post(client, make_call("leak", LEAK, agent_id="ag2"))
    assert client.get("/api/v1/evaluations/leak").status_code == 409  # exists, not evaluated yet
    process_all(client)
    c = client.get("/api/v1/calls/leak").json()
    assert c["status"] == "COMPLETED" and c["evaluation"]["severity"] == "CRITICAL" and c["evaluation"]["violations"]
    assert [a["status_to"] for a in c["audit"] if a["event_type"] == "TRANSITION"] == ["RECEIVED", "QUEUED", "EVALUATING", "COMPLETED"]
    e = client.get("/api/v1/evaluations/leak").json()
    assert e["score"] >= 90 and e["policy_version"] == "v1"
    assert client.get("/api/v1/calls/nope").status_code == 404
    assert client.get("/api/v1/evaluations/nope").status_code == 404

    lst = client.get("/api/v1/calls", params={"min_severity": "LOW", "order": "score"}).json()
    assert lst["total"] == 1 and lst["items"][0]["call_id"] == "leak"
    assert client.get("/api/v1/calls", params={"agent_id": "ag1"}).json()["total"] == 1
    assert client.get("/api/v1/calls", params={"category": "PAYMENT_CARD_EXPOSURE"}).json()["total"] == 1
    assert client.get("/api/v1/calls", params={"q": "cl"}).json()["total"] == 1
    page = client.get("/api/v1/calls", params={"limit": 1, "offset": 1}).json()
    assert page["total"] == 2 and len(page["items"]) == 1

    v = client.get("/api/v1/violations", params={"min_severity": "CRITICAL"}).json()
    assert v["total"] >= 2 and all(i["severity"] == "CRITICAL" for i in v["items"])
    assert all("4111" not in (i["evidence"] or "") for i in v["items"])


def test_analytics_and_metrics(client):
    for i in range(5):
        post(client, make_call(f"c{i}", LEAK if i % 2 else CLEAN_TURNS, agent_id=f"ag{i % 2}"))
    process_all(client)
    o = client.get("/api/v1/analytics/overview").json()
    assert o["total_calls"] == 5 and o["evaluated"] == 5 and o["flagged"] == 2 and o["queue_depth"] == 0
    assert o["by_severity"]["CRITICAL"] == 2 and o["latency"]["end_to_end"]["p95_ms"] is not None
    ag = client.get("/api/v1/analytics/agents").json()
    assert ag["total"] == 2 and ag["items"][0]["flagged"] >= 1 and ag["items"][0]["top_categories"]
    assert client.get("/api/v1/analytics/trends", params={"bucket": "hour"}).json()["points"]
    assert client.get("/api/v1/analytics/trends", params={"bucket": "year"}).status_code == 422
    m = client.get("/api/v1/metrics").json()
    assert m["queue_depth"] == 0 and m["throughput"]["completed_jobs"] == 5
    assert client.get("/api/v1/audit", params={"call_id": "c1"}).json()["items"]


def test_health_and_invariants_endpoints(client):
    h = client.get("/api/v1/health")
    assert h.status_code == 200 and h.json()["status"] == "ok"
    post(client, make_call("x", LEAK))
    process_all(client)
    r = client.get("/api/v1/invariants", params={"verify": "true"}).json()
    assert len(r["invariants"]) == 10 and r["verification"]["ok"] is True


def test_health_reports_503_when_db_is_gone(client, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("db down")

    monkeypatch.setattr(client.app.state.db, "read", boom)
    r = client.get("/api/v1/health")
    assert r.status_code == 503 and r.json()["status"] == "degraded"


@pytest.mark.parametrize("params", [{"status": "BOGUS"}, {"min_severity": "EXTREME"}, {"category": "X"}, {"limit": 0}, {"limit": 9999}, {"offset": -1}])
def test_bad_query_params_422(client, params):
    assert client.get("/api/v1/calls", params=params).status_code == 422


def test_sql_injection_in_filters_is_inert(client):
    post(client, make_call("safe", CLEAN_TURNS))
    r = client.get("/api/v1/calls", params={"agent_id": "x' OR '1'='1", "q": "%' OR 1=1 --"})
    assert r.status_code == 200 and r.json()["total"] == 0


# --------------------------------------------------------------------------- admin
def test_admin_endpoints_need_the_key(client, policy):
    body = policy.canonical_json()
    assert client.post("/api/v1/policies", content=body).status_code == 401
    assert client.post("/api/v1/policies", content=body, headers={"X-API-Key": "wrong"}).status_code == 403
    assert client.post("/api/v1/evaluations/reprocess").status_code == 401


def test_admin_disabled_without_configured_key(tmp_path):
    s = Settings(db_path=str(tmp_path / "n.db"), workers=0, admin_key=None)
    with TestClient(create_app(s, start_workers=False)) as c:
        assert c.post("/api/v1/policies", content="{}", headers={"X-API-Key": "anything"}).status_code == 403


def test_policy_update_live_and_validation(client, policy):
    h = {"X-API-Key": KEY}
    d = json.loads(policy.canonical_json())
    d["version"] = "v2"
    d["categories"]["UNSUPPORTED_CLAIM"]["weight"] = 0.2
    assert client.post("/api/v1/policies", content=json.dumps(d), headers=h).status_code == 201
    assert client.get("/api/v1/policies").json()["active"]["version"] == "v2"
    d["critical_floor"] = 1
    r = client.post("/api/v1/policies", content=json.dumps(d), headers=h)
    assert r.status_code == 422  # invalid (floor below CRITICAL band)
    d2 = json.loads(policy.canonical_json())
    d2["critical_floor"] = 99.0  # valid policy, but reuses version 'v1' with different content
    assert client.post("/api/v1/policies", content=json.dumps(d2), headers=h).status_code == 409
    assert client.post("/api/v1/policies", content="not json", headers=h).status_code == 422


def test_reprocess_only_failed(client):
    h = {"X-API-Key": KEY}
    post(client, make_call("done", CLEAN_TURNS))
    process_all(client)
    r = client.post("/api/v1/evaluations/reprocess", content=json.dumps({"call_ids": ["done"]}), headers=h)
    assert r.status_code == 200 and r.json()["requeued"] == 0
    assert client.post("/api/v1/evaluations/reprocess", content='{"call_ids": [1]}', headers=h).status_code == 422


def test_dashboard_and_openapi_served(client):
    assert client.get("/").status_code == 200
    assert client.get("/openapi.json").json()["info"]["title"] == "VoiceGuard"


def test_background_worker_pool_processes_end_to_end(tmp_path):
    s = Settings(db_path=str(tmp_path / "bg.db"), workers=3, poll_interval=0.01)
    with TestClient(create_app(s)) as c:
        for i in range(30):
            assert post(c, make_call(f"p{i}", LEAK if i % 3 == 0 else CLEAN_TURNS)).status_code == 201
        import time

        t0 = time.time()
        while time.time() - t0 < 30 and c.get("/api/v1/analytics/overview").json()["queue_depth"]:
            time.sleep(0.05)
        o = c.get("/api/v1/analytics/overview").json()
        assert o["evaluated"] == 30 and o["queue_depth"] == 0
        assert c.get("/api/v1/invariants", params={"verify": "true"}).json()["verification"]["ok"]


def test_database_outage_on_ingest_is_503_retry_after_and_nothing_is_stored(client, monkeypatch):
    from sqlalchemy.exc import OperationalError

    real_write = client.app.state.db.write

    def broken(*a, **k):
        raise OperationalError("INSERT", {}, Exception("disk I/O error"))

    monkeypatch.setattr(client.app.state.db, "write", broken)
    r = post(client, make_call("o1", CLEAN_TURNS))
    assert r.status_code == 503 and r.headers["retry-after"] == "5" and r.json()["retry"] is True
    monkeypatch.setattr(client.app.state.db, "write", real_write)  # outage over: the same request now succeeds
    assert post(client, make_call("o1", CLEAN_TURNS)).status_code == 201
    assert client.get("/api/v1/analytics/overview").json()["total_calls"] == 1
