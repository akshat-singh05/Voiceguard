"""Command line entrypoints (what the container runs).

  python -m src.cli demo [--n 1500] [--serve]     simulated sample workflow, then invariant scan (+ API/dashboard)
  python -m src.cli run --input calls.jsonl       ingest + evaluate + verify an UNSEEN dataset (JSONL, one call per line)
  python -m src.cli verify                        scan the database for invariant violations (exit 1 if any)
  python -m src.cli serve                         API + dashboard on an existing database

Exit code is non-zero if any invariant is violated or any call failed to reach a final state.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

from sqlalchemy import text

from src.api import queries
from src.config import Settings, load_policy
from src.config.store import PolicyStore
from src.db import Database
from src.ingestion import ingest_one
from src.ingestion.jsonl import iter_lines
from src.invariants.checker import verify_database
from src.synth.generator import generate_many
from src.workers.worker import build_pool

BAR = "-" * 78


def _open(settings: Settings, fresh: bool) -> tuple[Database, PolicyStore]:
    if fresh:
        for suffix in ("", "-wal", "-shm"):
            Path(settings.db_path + suffix).unlink(missing_ok=True)
    db = Database(settings.db_path, synchronous=settings.synchronous, busy_timeout_ms=settings.busy_timeout_ms)
    db.init_schema()
    return db, PolicyStore(db, load_policy())


def _process(db: Database, store: PolicyStore, settings: Settings, timeout: float = 3600.0) -> float:
    pool, _ = build_pool(db, store, settings)
    t0 = time.perf_counter()
    pool.start()
    ok = pool.drain(db, timeout=timeout)
    pool.stop()
    if not ok:
        print("WARNING: queue did not drain before the timeout", file=sys.stderr)
    return time.perf_counter() - t0


def _summary(db: Database, store: PolicyStore, wall: float | None = None) -> int:
    with db.read() as conn:
        o = queries.overview(conn)
        rej = conn.execute(text("SELECT code, COUNT(*) FROM rejected_records GROUP BY code ORDER BY 2 DESC")).all()
        conflicts = conn.execute(text("SELECT COUNT(*) FROM audit_log WHERE event_type='CONFLICT_REJECTED'")).scalar_one()
    rep = verify_database(db, lookup=store.get)
    print(BAR)
    print(f"calls stored: {o['total_calls']}   by status: {o['by_status']}")
    print(f"rejected records (invalid input, recorded not dropped): {o['rejected_records']}  {dict(rej)}   conflicting resubmissions: {conflicts}")
    print(f"severity: { {k: v for k, v in o['by_severity'].items() if v} }   flagged (>= LOW): {o['flagged']} ({(o['flagged_rate'] or 0):.1%})")
    cats = Counter()
    for c in o["by_category"]:
        cats[c["category"]] += c["n"]
    print("violations by category: " + ", ".join(f"{k}={v}" for k, v in cats.most_common()))
    lat = o["latency"]["end_to_end"]
    if wall:
        print(f"processed in {wall:.1f}s -> {o['evaluated'] / wall:.0f} calls/s   latency incl. queue wait (this demo ingests first, then processes) p50/p95/p99 = "
              f"{lat['p50_ms']}/{lat['p95_ms']}/{lat['p99_ms']} ms")
    print(f"INVARIANT SCAN: {'ALL 10 HOLD' if rep.ok else 'VIOLATIONS FOUND'}   {json.dumps(rep.summary()) if not rep.ok else ''}")
    print(BAR)
    stuck = sum(v for k, v in o["by_status"].items() if k in ("QUEUED", "EVALUATING", "FAILED"))
    return 0 if rep.ok and stuck == 0 else 1


def cmd_demo(a: argparse.Namespace, settings: Settings) -> int:
    print("VoiceGuard demo: ALL DATA BELOW IS SIMULATED (src/synth); transcripts are text, not audio.")
    db, store = _open(settings, fresh=True)
    policy = store.get_active()
    t0 = time.perf_counter()
    per = a.n // 3
    n_in = 0
    for pool, seed in (("A", 7), ("B", 8), ("C", 9)):  # three disjoint phrasing pools
        for rec, _ in generate_many(per, seed=seed, pool=pool, prefix=f"demo{pool}"):
            ingest_one(db, rec, policy=policy, max_attempts=settings.max_attempts, actor="demo")
            n_in += 1
    # deliberately hostile records, to show they are handled and recorded rather than crashing the run:
    dup, _ = next(generate_many(1, seed=7, pool="A", prefix="demoA"))
    conflict = {**dup, "transcript": [{"speaker": "agent", "text": "tampered resubmission"}]}
    for bad in ("{not json", {"call_id": "no-transcript"}, {"call_id": "x", "transcript": []}, 42, dup, conflict):
        ingest_one(db, bad, policy=policy, actor="demo")
    print(f"ingested {n_in} simulated calls + 6 hostile/duplicate records in {time.perf_counter() - t0:.1f}s; evaluating with {settings.workers} workers ...")
    wall = _process(db, store, settings)
    code = _summary(db, store, wall)
    if a.serve:
        db.dispose()
        return code or serve(settings)
    print("Dashboard/API: run `make serve` (or `python -m src.cli demo --serve`) then open http://localhost:8000/  (OpenAPI: /docs)")
    return code


def cmd_run(a: argparse.Namespace, settings: Settings) -> int:
    db, store = _open(settings, fresh=a.fresh)
    policy = store.get_active()
    t0 = time.perf_counter()
    counts: Counter = Counter()
    for raw in iter_lines(a.input):
        counts[ingest_one(db, raw, policy=policy, max_attempts=settings.max_attempts, actor="jsonl").outcome] += 1
    print(f"ingest outcomes: {dict(counts)} in {time.perf_counter() - t0:.1f}s")
    wall = _process(db, store, settings)
    return _summary(db, store, wall)


def cmd_verify(a: argparse.Namespace, settings: Settings) -> int:
    db, store = _open(settings, fresh=False)
    rep = verify_database(db, lookup=store.get)
    print(json.dumps(rep.summary(), indent=1))
    return 0 if rep.ok else 1


def serve(settings: Settings) -> int:
    import uvicorn

    from src.api.app import create_app

    print("API + dashboard on http://localhost:8000/   (OpenAPI docs: /docs)")
    uvicorn.run(create_app(settings), host="0.0.0.0", port=int(os.environ.get("PORT", "8000")), log_level="warning")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="voiceguard", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=None, help="SQLite path (default: $VG_DB_PATH or data/voiceguard.db)")
    ap.add_argument("--workers", type=int, default=None)
    sub = ap.add_subparsers(dest="cmd")
    d = sub.add_parser("demo"); d.add_argument("--n", type=int, default=1500); d.add_argument("--serve", action="store_true")
    r = sub.add_parser("run"); r.add_argument("--input", required=True); r.add_argument("--fresh", action="store_true")
    sub.add_parser("verify")
    sub.add_parser("serve")
    a = ap.parse_args(argv)
    s = Settings.from_env()
    if a.db:
        s = Settings(**{**s.__dict__, "db_path": a.db})
    if a.workers is not None:
        s = Settings(**{**s.__dict__, "workers": a.workers})
    if a.cmd in (None, "demo"):
        a.n = getattr(a, "n", 1500)
        a.serve = getattr(a, "serve", False)
        return cmd_demo(a, s)
    if a.cmd == "serve":
        return serve(s)
    return {"run": cmd_run, "verify": cmd_verify}[a.cmd](a, s)


if __name__ == "__main__":
    sys.exit(main())
