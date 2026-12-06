"""FastAPI application: ingestion, query, analytics, admin and a static dashboard.

The worker pool runs inside this process (started in the lifespan hook), which is why a single
`docker run` is enough. Read endpoints are unauthenticated (this is a demo/eval build: put a gateway
in front in production); policy changes and reprocessing require X-API-Key == VG_ADMIN_KEY.
"""

from __future__ import annotations

import hmac
import json
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any, Sequence

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError
from sqlalchemy.exc import OperationalError
from starlette.concurrency import run_in_threadpool

from src.api import queries
from src.config import Policy, Settings, load_policy, policy_from_dict
from src.config.store import PolicyConflict, PolicyStore
from src.db.engine import Database
from src.evaluation.semantic import SemanticEvaluator
from src.config.policy import LimitsCfg
from src.ingestion.models import parse_payload
from src.ingestion.service import ingest_one
from src.invariants.checker import verify_database
from src.invariants.definitions import INVARIANTS, Category, Severity
from src.workers.queue import requeue_failed
from src.workers.worker import Metrics, WorkerPool, build_pool

STATIC = Path(__file__).parent / "static"
SEVERITIES = [s.name for s in Severity if s != Severity.NONE]
MAX_BATCH = 2000
# stored payloads were already admitted at ingest; re-parsing for display must not re-apply (possibly tighter) limits
_ADMITTED = LimitsCfg(max_payload_bytes=10**9, max_turns=10**7, max_turn_chars=10**8)

router = APIRouter(prefix="/api/v1")


def _st(request: Request):
    return request.app.state


def require_admin(request: Request, x_api_key: Annotated[str | None, Header()] = None) -> None:
    key = _st(request).settings.admin_key
    if not key:
        raise HTTPException(403, "admin endpoints are disabled (VG_ADMIN_KEY is not set)")
    if not x_api_key:
        raise HTTPException(401, "missing X-API-Key header")
    if not hmac.compare_digest(x_api_key.encode(), key.encode()):
        raise HTTPException(403, "invalid API key")


Limit = Annotated[int, Query(ge=1, le=500)]
Offset = Annotated[int, Query(ge=0)]


def _check_enum(value: str | None, allowed: Sequence[str], name: str) -> str | None:
    if value is not None and value not in allowed:
        raise HTTPException(422, f"{name} must be one of {list(allowed)}")
    return value


# --------------------------------------------------------------------------- ingestion
@router.post("/calls/ingest", status_code=201)
async def ingest(request: Request):
    s = _st(request)
    policy = s.store.get_active()
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > 2 * policy.limits.max_payload_bytes:
        return JSONResponse({"outcome": "REJECTED", "code": "payload_too_large", "status_code": 413}, status_code=413)
    body = await request.body()
    r = await run_in_threadpool(ingest_one, s.db, body, policy=policy, max_attempts=s.settings.max_attempts, actor="api")
    s.metrics.inc(f"ingest_{r.outcome.lower()}")
    code = 413 if r.code == "payload_too_large" else r.http_status
    return JSONResponse(r.as_dict() | {"status_code": code}, status_code=code)


@router.post("/calls/batch")
async def ingest_batch(request: Request):
    s = _st(request)
    policy = s.store.get_active()
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > 50 * 1024 * 1024:
        raise HTTPException(413, "batch body too large (max 50 MiB)")
    try:
        data = json.loads(await request.body())
    except ValueError as e:
        raise HTTPException(422, f"body is not valid JSON: {e}") from None
    items = data.get("calls") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise HTTPException(422, "body must be a JSON array or {\"calls\": [...]}")
    if len(items) > MAX_BATCH:
        raise HTTPException(413, f"batch too large: {len(items)} > {MAX_BATCH}")

    def work() -> list[dict[str, Any]]:
        out = []
        for it in items:  # each record is its own transaction: one bad record cannot poison the batch
            r = ingest_one(s.db, it, policy=policy, max_attempts=s.settings.max_attempts, actor="api-batch")
            s.metrics.inc(f"ingest_{r.outcome.lower()}")
            out.append(r.as_dict())
        return out

    results = await run_in_threadpool(work)
    tally: dict[str, int] = {}
    for r in results:
        tally[r["outcome"]] = tally.get(r["outcome"], 0) + 1
    return {"received": len(items), "summary": tally, "results": results}


# --------------------------------------------------------------------------- queries
@router.get("/calls")
def list_calls(
    request: Request, status: str | None = None, agent_id: str | None = None, min_severity: str | None = None,
    category: str | None = None, q: str | None = None, order: str = "recent", limit: Limit = 50, offset: Offset = 0,
):
    _check_enum(status, ["QUEUED", "EVALUATING", "COMPLETED", "NEEDS_REVIEW", "FAILED"], "status")
    _check_enum(min_severity, SEVERITIES, "min_severity")
    _check_enum(category, [c.value for c in Category], "category")
    _check_enum(order, ["recent", "score"], "order")
    with _st(request).db.read() as conn:
        return queries.list_calls(conn, status=status, agent_id=agent_id, min_severity=min_severity, category=category,
                                  q=q, order=order, limit=limit, offset=offset)


@router.get("/calls/{call_id}")
def get_call(call_id: str, request: Request):
    with _st(request).db.read() as conn:
        c = queries.get_call(conn, call_id)
    if c is None:
        raise HTTPException(404, f"call {call_id!r} not found")
    # normalised turns for display (the stored payload may use any of the accepted field-name variants)
    parsed = parse_payload(c.pop("payload"), _ADMITTED)
    c["turns"] = [{"index": t.index, "speaker": t.speaker, "text": t.text} for t in parsed.turns]
    return c


@router.get("/evaluations/{call_id}")
def get_evaluation(call_id: str, request: Request):
    with _st(request).db.read() as conn:
        c = queries.get_call(conn, call_id)
    if c is None:
        raise HTTPException(404, f"call {call_id!r} not found")
    if c["evaluation"] is None:
        # the call exists but has no verdict yet (or failed): 409 tells the client "not available in this state"
        raise HTTPException(409, f"call {call_id!r} has no evaluation (status={c['status']})")
    return {"call_id": call_id, "status": c["status"], **c["evaluation"]}


@router.get("/violations")
def list_violations(request: Request, category: str | None = None, min_severity: str | None = None,
                    agent_id: str | None = None, limit: Limit = 50, offset: Offset = 0):
    _check_enum(category, [c.value for c in Category], "category")
    _check_enum(min_severity, SEVERITIES, "min_severity")
    with _st(request).db.read() as conn:
        return queries.list_violations(conn, category=category, min_severity=min_severity, agent_id=agent_id,
                                       limit=limit, offset=offset)


@router.get("/audit")
def search_audit(request: Request, call_id: str | None = None, event_type: str | None = None,
                 since_seq: Offset = 0, limit: Limit = 100):
    from src.audit.log import search

    with _st(request).db.read() as conn:
        return {"items": search(conn, call_id=call_id, event_type=event_type, since_seq=since_seq, limit=limit)}


# --------------------------------------------------------------------------- analytics / ops
@router.get("/analytics/overview")
def analytics_overview(request: Request):
    with _st(request).db.read() as conn:
        return queries.overview(conn)


@router.get("/analytics/trends")
def analytics_trends(request: Request, bucket: str = "day", limit: Annotated[int, Query(ge=1, le=365)] = 90):
    _check_enum(bucket, ["day", "hour"], "bucket")
    with _st(request).db.read() as conn:
        return {"bucket": bucket, "points": queries.trends(conn, bucket, limit)}


@router.get("/analytics/agents")
def analytics_agents(request: Request, limit: Limit = 50, offset: Offset = 0):
    with _st(request).db.read() as conn:
        return queries.agents(conn, limit, offset)


@router.get("/metrics")
def metrics(request: Request):
    s = _st(request)
    with s.db.read() as conn:
        lat, thr, depth = queries.latency_stats(conn), queries.throughput(conn), queries.queue_depth(conn)
    return {
        "uptime_seconds": round(time.time() - s.started_at, 1),
        "workers": s.settings.workers if s.pool else 0,
        "worker_counters": s.metrics.snapshot(),
        "queue_depth": depth,
        "latency": lat,
        "throughput": thr,
        "note": "latency/throughput are derived from the jobs table (source of truth across restarts)",
    }


@router.get("/health")
def health(request: Request):
    s = _st(request)
    try:
        with s.db.read() as conn:
            depth = queries.queue_depth(conn)
        return {"status": "ok", "db": "ok", "workers": s.settings.workers if s.pool else 0, "queue_depth": depth,
                "policy_version": s.store.get_active().version}
    except Exception as e:  # DB outage: report it honestly instead of a hollow 200
        return JSONResponse({"status": "degraded", "db": f"error: {type(e).__name__}"}, status_code=503)


@router.get("/invariants")
def invariants(request: Request, verify: bool = False):
    out: dict[str, Any] = {"invariants": [i.__dict__ for i in INVARIANTS]}
    if verify:  # full-DB scan: O(rows); fine for demos, schedule it off-peak in production
        out["verification"] = verify_database(_st(request).db, lookup=_st(request).store.get).summary()
    return out


# --------------------------------------------------------------------------- policy + admin
@router.get("/policies")
def get_policies(request: Request):
    s = _st(request)
    return {"active": s.store.get_active().model_dump(mode="json"), "versions": s.store.list_versions()}


@router.post("/policies", dependencies=[Depends(require_admin)], status_code=201)
async def post_policy(request: Request):
    try:
        policy = policy_from_dict(json.loads(await request.body()))
    except ValueError as e:  # includes pydantic ValidationError and JSON errors
        detail = e.errors(include_url=False) if isinstance(e, ValidationError) else str(e)
        return JSONResponse({"error": "invalid policy", "detail": json.loads(json.dumps(detail, default=str))}, status_code=422)
    try:
        await run_in_threadpool(_st(request).store.activate, policy, "admin-api")
    except PolicyConflict as e:
        raise HTTPException(409, str(e)) from None
    return {"activated": policy.version, "content_hash": policy.content_hash}


@router.post("/evaluations/reprocess", dependencies=[Depends(require_admin)])
async def reprocess(request: Request):
    body: Any = {}
    raw = await request.body()
    if raw:
        try:
            body = json.loads(raw)
        except ValueError:
            raise HTTPException(422, "body must be JSON") from None
    ids = body.get("call_ids") if isinstance(body, dict) else None
    if ids is not None and (not isinstance(ids, list) or not all(isinstance(i, str) for i in ids)):
        raise HTTPException(422, "call_ids must be a list of strings")
    n = await run_in_threadpool(requeue_failed, _st(request).db, ids, actor="admin-api")
    return {"requeued": n, "note": "only FAILED calls are reprocessed; evaluated calls are immutable"}


# --------------------------------------------------------------------------- app factory
def create_app(
    settings: Settings | None = None,
    *,
    policy: Policy | None = None,
    semantic: Sequence[SemanticEvaluator] | None = None,
    start_workers: bool = True,
) -> FastAPI:
    settings = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db = Database(settings.db_path, synchronous=settings.synchronous, busy_timeout_ms=settings.busy_timeout_ms)
        db.init_schema()
        store = PolicyStore(db, policy or load_policy())
        evaluators = list(semantic) if semantic is not None else build_semantic(settings)
        pool: WorkerPool | None = None
        metrics = Metrics()
        if start_workers and settings.workers > 0:
            pool, metrics = build_pool(db, store, settings, semantic=evaluators, metrics=metrics)
            pool.start()
        app.state.db, app.state.store, app.state.settings = db, store, settings
        app.state.pool, app.state.metrics, app.state.started_at = pool, metrics, time.time()
        app.state.semantic = evaluators
        try:
            yield
        finally:
            if pool:
                pool.stop()
            db.dispose()

    app = FastAPI(
        title="VoiceGuard",
        version="0.1.0",
        description="Audit pipeline for autonomous voice-agent call transcripts (text transcripts, not audio).",
        lifespan=lifespan,
    )
    app.include_router(router)

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html")

    if STATIC.exists():
        app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.exception_handler(OperationalError)
    async def db_unavailable(_: Request, exc: OperationalError):
        # Database locked/unreachable/disk error: nothing was committed (every write is one transaction), so the
        # client may safely retry the same request; duplicates are idempotent.
        return JSONResponse({"error": "database_unavailable", "retry": True}, status_code=503, headers={"Retry-After": "5"})

    @app.exception_handler(Exception)
    async def unhandled(_: Request, exc: Exception):  # never leak internals; log is in the server output
        return JSONResponse({"error": "internal_error", "type": type(exc).__name__}, status_code=500)

    return app


def build_semantic(settings: Settings) -> list[SemanticEvaluator]:
    """Semantic evaluators. Only rules-only mode ships: there is no local classifier and no live LLM client.

    To add a real LLM, implement `LLMClient.complete` and pass `semantic=[LLMEvaluator(client)]` to `create_app`
    (tests do this with a fault-injectable fake). Asking for anything else fails loudly instead of silently
    running without the evaluator you thought you had."""
    import os

    mode = os.environ.get("VG_SEMANTIC", "rules").lower()
    if mode != "rules":
        raise RuntimeError(f"VG_SEMANTIC={mode!r} is not available: only 'rules' ships (no classifier / live LLM client)")
    return []


app = create_app  # `uvicorn src.api.app:create_app --factory`
