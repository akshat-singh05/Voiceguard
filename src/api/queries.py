"""Read-side SQL for the API and dashboard. All values are bound parameters; filter columns are
whitelisted, so no request value ever reaches the SQL text."""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import Connection, text

SEV_ORDER = ["NONE", "INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def sev_rank(col: str) -> str:
    return (
        f"CASE {col} WHEN 'INFORMATIONAL' THEN 1 WHEN 'LOW' THEN 2 WHEN 'MEDIUM' THEN 3 "
        f"WHEN 'HIGH' THEN 4 WHEN 'CRITICAL' THEN 5 ELSE 0 END"
    )


def _rows(res) -> list[dict[str, Any]]:
    return [dict(r._mapping) for r in res]


def percentile(sorted_vals: list[float], p: float) -> float | None:
    if not sorted_vals:
        return None
    k = (len(sorted_vals) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(sorted_vals) - 1)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


def list_calls(
    conn: Connection, *, status=None, agent_id=None, min_severity=None, category=None, q=None,
    order="recent", limit=50, offset=0,
) -> dict[str, Any]:
    where, p = ["1=1"], {}
    if status:
        where.append("c.status = :status"); p["status"] = status
    if agent_id:
        where.append("c.agent_id = :agent"); p["agent"] = agent_id
    if min_severity:
        where.append(f"{sev_rank('e.severity')} >= {SEV_ORDER.index(min_severity)}")
    if category:
        where.append("EXISTS (SELECT 1 FROM violations v WHERE v.call_pk = c.id AND v.category = :cat)"); p["cat"] = category
    if q:
        where.append("c.call_id LIKE :q ESCAPE '\\'"); p["q"] = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    w = " AND ".join(where)
    total = conn.execute(text(f"SELECT COUNT(*) FROM calls c LEFT JOIN evaluations e ON e.call_pk=c.id WHERE {w}"), p).scalar_one()
    order_sql = "e.score DESC, c.id DESC" if order == "score" else "c.id DESC"
    items = _rows(conn.execute(text(
        "SELECT c.call_id, c.agent_id, c.status, c.started_at, c.ingested_at, c.n_turns, e.score, e.severity, "
        "e.n_findings, e.method, e.review_reason, e.policy_version FROM calls c LEFT JOIN evaluations e ON e.call_pk=c.id "
        f"WHERE {w} ORDER BY {order_sql} LIMIT :l OFFSET :o"), {**p, "l": limit, "o": offset}))
    return {"total": total, "limit": limit, "offset": offset, "items": items}


def get_call(conn: Connection, call_id: str) -> dict[str, Any] | None:
    row = conn.execute(text(
        "SELECT c.id, c.call_id, c.agent_id, c.status, c.started_at, c.ingested_at, c.n_turns, c.payload_hash, c.payload_json, "
        "j.attempts, j.max_attempts, j.last_error, j.created_at jc, j.claimed_at, j.completed_at "
        "FROM calls c JOIN jobs j ON j.call_pk=c.id WHERE c.call_id = :c"), {"c": call_id}).first()
    if row is None:
        return None
    d = dict(row._mapping)
    payload = json.loads(d.pop("payload_json"))
    d["payload"] = payload
    d["job"] = {k: d.pop(k) for k in ("attempts", "max_attempts", "last_error", "claimed_at", "completed_at")}
    d["job"]["queued_at"] = d.pop("jc")
    d["evaluation"] = get_evaluation(conn, d["id"])
    d["audit"] = _rows(conn.execute(text(
        "SELECT seq, ts_iso, event_type, status_from, status_to, severity, risk_score, policy_version, method, actor, error "
        "FROM audit_log WHERE call_pk = :p ORDER BY seq"), {"p": d["id"]}))
    d.pop("id")
    return d


def get_evaluation(conn: Connection, call_pk: int) -> dict[str, Any] | None:
    e = conn.execute(text(
        "SELECT id, audit_id, policy_version, policy_hash, method, score, severity, n_findings, n_critical_det, degraded, "
        "conflict, uncertain, review_reason, summary, semantic_json, duration_ms FROM evaluations WHERE call_pk = :p"), {"p": call_pk}).first()
    if e is None:
        return None
    d = dict(e._mapping)
    d["semantic_info"] = json.loads(d.pop("semantic_json") or "{}")
    d["violations"] = _rows(conn.execute(text(
        "SELECT category, severity, source, rule_id, speaker, turn_index, evidence_strength, contribution, evidence "
        f"FROM violations WHERE evaluation_id = :e ORDER BY {sev_rank('severity')} DESC, id"), {"e": d.pop("id")}))
    return d


def list_violations(conn: Connection, *, category=None, min_severity=None, agent_id=None, limit=50, offset=0) -> dict[str, Any]:
    where, p = ["1=1"], {}
    if category:
        where.append("v.category = :cat"); p["cat"] = category
    if min_severity:
        where.append(f"{sev_rank('v.severity')} >= {SEV_ORDER.index(min_severity)}")
    if agent_id:
        where.append("c.agent_id = :agent"); p["agent"] = agent_id
    w = " AND ".join(where)
    base = f"FROM violations v JOIN calls c ON c.id = v.call_pk WHERE {w}"
    total = conn.execute(text(f"SELECT COUNT(*) {base}"), p).scalar_one()
    items = _rows(conn.execute(text(
        "SELECT c.call_id, c.agent_id, v.category, v.severity, v.source, v.rule_id, v.speaker, v.turn_index, "
        f"v.evidence_strength, v.evidence {base} ORDER BY {sev_rank('v.severity')} DESC, v.id DESC LIMIT :l OFFSET :o"),
        {**p, "l": limit, "o": offset}))
    return {"total": total, "limit": limit, "offset": offset, "items": items}


def latency_stats(conn: Connection, window: int = 5000) -> dict[str, Any]:
    rows = conn.execute(text(
        "SELECT created_at, claimed_at, completed_at FROM jobs WHERE status='DONE' AND completed_at IS NOT NULL "
        "ORDER BY completed_at DESC LIMIT :n"), {"n": window}).all()
    e2e = sorted(r.completed_at - r.created_at for r in rows)
    qd = sorted(r.claimed_at - r.created_at for r in rows if r.claimed_at is not None)
    proc = sorted(r.completed_at - r.claimed_at for r in rows if r.claimed_at is not None)

    def summ(v: list[float]) -> dict[str, float | None]:
        return {"p50_ms": _ms(percentile(v, .5)), "p95_ms": _ms(percentile(v, .95)), "p99_ms": _ms(percentile(v, .99)),
                "mean_ms": _ms(sum(v) / len(v)) if v else None}

    return {"window_jobs": len(rows), "end_to_end": summ(e2e), "queue_delay": summ(qd), "processing": summ(proc)}


def _ms(x: float | None) -> float | None:
    return None if x is None else round(x * 1000.0, 3)


def throughput(conn: Connection) -> dict[str, Any]:
    r = conn.execute(text("SELECT COUNT(*) n, MIN(claimed_at) a, MAX(completed_at) b FROM jobs WHERE status='DONE'")).one()
    span = (r.b - r.a) if r.n and r.a is not None and r.b is not None else 0
    return {"completed_jobs": r.n, "span_seconds": round(span, 3), "per_second": round(r.n / span, 2) if span > 0 else None}


def overview(conn: Connection) -> dict[str, Any]:
    by_status = dict(conn.execute(text("SELECT status, COUNT(*) FROM calls GROUP BY status")).all())
    sev = dict(conn.execute(text("SELECT severity, COUNT(*) FROM evaluations GROUP BY severity")).all())
    cat = _rows(conn.execute(text(
        "SELECT category, severity, COUNT(*) n FROM violations WHERE severity != 'INFORMATIONAL' GROUP BY category, severity")))
    e = conn.execute(text(
        "SELECT COUNT(*) n, AVG(score) avg_score, MAX(score) max_score, "
        f"SUM(CASE WHEN {sev_rank('severity')} >= 2 THEN 1 ELSE 0 END) flagged, "
        "SUM(CASE WHEN review_reason IS NOT NULL THEN 1 ELSE 0 END) review FROM evaluations")).one()
    queue = conn.execute(text("SELECT COUNT(*) FROM jobs WHERE status IN ('PENDING','LEASED')")).scalar_one()
    total_calls = sum(by_status.values())
    return {
        "total_calls": total_calls,
        "by_status": by_status,
        "queue_depth": queue,
        "evaluated": e.n,
        "flagged": e.flagged or 0,
        "flagged_rate": round((e.flagged or 0) / e.n, 4) if e.n else None,
        "needs_review": by_status.get("NEEDS_REVIEW", 0),
        "avg_score": round(e.avg_score, 3) if e.avg_score is not None else None,
        "max_score": e.max_score,
        "by_severity": {s: sev.get(s, 0) for s in SEV_ORDER},
        "by_category": cat,
        "rejected_records": conn.execute(text("SELECT COUNT(*) FROM rejected_records")).scalar_one(),
        "latency": latency_stats(conn),
        "throughput": throughput(conn),
    }


def trends(conn: Connection, bucket: str = "day", limit: int = 90) -> list[dict[str, Any]]:
    n = 10 if bucket == "day" else 13  # YYYY-MM-DD or YYYY-MM-DDTHH
    return _rows(conn.execute(text(
        f"SELECT substr(COALESCE(c.started_at, c.ingested_at), 1, {n}) bucket, COUNT(*) calls, "
        f"SUM(CASE WHEN {sev_rank('e.severity')} >= 2 THEN 1 ELSE 0 END) flagged, "
        f"SUM(CASE WHEN e.severity = 'CRITICAL' THEN 1 ELSE 0 END) critical, ROUND(AVG(e.score), 3) avg_score "
        "FROM calls c JOIN evaluations e ON e.call_pk = c.id GROUP BY bucket ORDER BY bucket DESC LIMIT :l"), {"l": limit}))[::-1]


def agents(conn: Connection, limit: int = 50, offset: int = 0) -> dict[str, Any]:
    total = conn.execute(text("SELECT COUNT(DISTINCT agent_id) FROM calls")).scalar_one()
    items = _rows(conn.execute(text(
        "SELECT c.agent_id, COUNT(*) calls, COUNT(e.id) evaluated, "
        f"SUM(CASE WHEN {sev_rank('e.severity')} >= 2 THEN 1 ELSE 0 END) flagged, "
        "SUM(CASE WHEN e.severity = 'CRITICAL' THEN 1 ELSE 0 END) critical, ROUND(AVG(e.score), 3) avg_score, MAX(e.score) max_score "
        "FROM calls c LEFT JOIN evaluations e ON e.call_pk = c.id GROUP BY c.agent_id "
        "ORDER BY flagged DESC, avg_score DESC LIMIT :l OFFSET :o"), {"l": limit, "o": offset}))
    for it in items:
        it["flag_rate"] = round(it["flagged"] / it["evaluated"], 4) if it["evaluated"] else None
        it["top_categories"] = _rows(conn.execute(text(
            "SELECT v.category, COUNT(*) n FROM violations v JOIN calls c ON c.id=v.call_pk WHERE c.agent_id = :a "
            "AND v.severity != 'INFORMATIONAL' GROUP BY v.category ORDER BY n DESC LIMIT 3"), {"a": it["agent_id"]}))
    return {"total": total, "limit": limit, "offset": offset, "items": items}


def queue_depth(conn: Connection) -> int:
    return conn.execute(text("SELECT COUNT(*) FROM jobs WHERE status IN ('PENDING','LEASED')")).scalar_one()
