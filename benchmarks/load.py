"""System load benchmark: ingest + evaluate + persist + audit + invariant gate, end to end, on SIMULATED calls.

Everything measured here is MEASURED on this machine (see "environment" in the output); nothing is projected.
Latency definitions (from the jobs table, so they are measured the same way the /metrics endpoint reports them):
  queue_delay = claimed_at - created_at    end_to_end = completed_at - created_at    processing = completed_at - claimed_at
Profiles:
  max    producer thread ingests as fast as it can WHILE workers process (saturation)
  burst  ingest everything first with workers stopped, then start workers (worst-case queue delay)
  paced  producer is rate limited to --rate calls/s (what an un-saturated system looks like)
Each (tier, profile) is repeated --repeats times with different seeds; median and spread are reported.
The database lives in a temp directory (never inside a synced folder).

usage: python -m benchmarks.load --tiers 1000,10000 --repeats 3 --profiles max,burst --workers 4
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import sqlite3
import statistics
import tempfile
import threading
import time
from pathlib import Path

from sqlalchemy import text

from src.config import Settings, load_policy
from src.config.store import PolicyStore
from src.db import Database
from src.ingestion import ingest_one
from src.invariants.checker import verify_database
from src.synth.generator import generate_many
from src.workers.worker import build_pool


def pct(v: list[float], p: float) -> float | None:
    if not v:
        return None
    v = sorted(v)
    k = (len(v) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(v) - 1)
    return v[lo] + (v[hi] - v[lo]) * (k - lo)


def summ(v: list[float]) -> dict[str, float | None]:
    ms = lambda x: None if x is None else round(x * 1000, 3)  # noqa: E731
    return {"mean_ms": ms(sum(v) / len(v)) if v else None, "p50_ms": ms(pct(v, .5)), "p95_ms": ms(pct(v, .95)), "p99_ms": ms(pct(v, .99)),
            "max_ms": ms(max(v)) if v else None}


def environment(workers: int) -> dict:
    env = {"platform": platform.platform(), "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
           "cpu_count_logical": os.cpu_count(), "workers": workers, "worker_model": "threads (GIL-bound for the rule engine)"}
    try:
        import psutil

        env["cpu_count_physical"] = psutil.cpu_count(logical=False)
        env["ram_gb"] = round(psutil.virtual_memory().total / 2**30, 1)
    except ImportError:
        pass
    env["cpu_model"] = platform.processor()
    try:
        import subprocess

        env["git_commit"] = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, timeout=5).stdout.strip() or None
    except Exception:  # noqa: BLE001 - best effort metadata
        env["git_commit"] = None
    return env


def run_once(n: int, profile: str, seed: int, workers: int, rate: float, tmp_root: str) -> dict:
    d = tempfile.mkdtemp(prefix="vgbench_", dir=tmp_root)
    try:
        settings = Settings(db_path=os.path.join(d, "bench.db"), workers=workers, poll_interval=0.005)
        db = Database(settings.db_path, synchronous=settings.synchronous)
        db.init_schema()
        policy = load_policy()
        store = PolicyStore(db, policy)
        pool, metrics = build_pool(db, store, settings)
        calls = [rec for rec, _ in generate_many(n, seed=seed, pool="A", prefix=f"b{seed}")]
        ing_lat: list[float] = []
        outcomes: dict[str, int] = {}

        def producer() -> None:
            for i, rec in enumerate(calls):
                t0 = time.perf_counter()
                r = ingest_one(db, rec, policy=policy, max_attempts=settings.max_attempts)
                ing_lat.append(time.perf_counter() - t0)
                outcomes[r.outcome] = outcomes.get(r.outcome, 0) + 1
                if profile == "paced":
                    due = t_start + (i + 1) / rate
                    if (sleep := due - time.perf_counter()) > 0:
                        time.sleep(sleep)

        t_start = time.perf_counter()
        if profile == "burst":
            producer()
            t_ingested = time.perf_counter()
            pool.start()
        else:
            pool.start()
            th = threading.Thread(target=producer)
            th.start()
            th.join()
            t_ingested = time.perf_counter()
        drained = pool.drain(db, timeout=3600)
        t_done = time.perf_counter()
        pool.stop()

        with db.read() as c:
            rows = c.execute(text("SELECT status, created_at, claimed_at, completed_at FROM jobs")).all()
            ev_ms = [r[0] for r in c.execute(text("SELECT duration_ms FROM evaluations"))]
            by_status = dict(c.execute(text("SELECT status, COUNT(*) FROM calls GROUP BY status")).all())
        done = [r for r in rows if r.status == "DONE"]
        e2e = [r.completed_at - r.created_at for r in done]
        qd = [r.claimed_at - r.created_at for r in done]
        proc = [r.completed_at - r.claimed_at for r in done]
        tv = time.perf_counter()
        rep = verify_database(db, lookup=store.get)
        verify_s = time.perf_counter() - tv
        wall = t_done - t_start
        db_mb = round(sum(f.stat().st_size for f in Path(d).glob("bench.db*")) / 2**20, 1)
        db.dispose()
        return {
            "n": n, "profile": profile, "seed": seed, "drained": drained, "wall_s": round(wall, 2),
            "throughput_per_s": round(n / wall, 1), "ingest_per_s": round(n / (t_ingested - t_start), 1),
            "ingest_latency": summ(ing_lat), "end_to_end": summ(e2e), "queue_delay": summ(qd), "processing": summ(proc),
            "rule_eval_cpu": summ([x / 1000 for x in ev_ms]),
            "success_rate": round(len(done) / n, 5), "error_rate": round(by_status.get("FAILED", 0) / n, 5),
            "by_status": by_status, "ingest_outcomes": outcomes, "worker_counters": metrics.snapshot(),
            "invariants_ok": rep.ok, "invariant_summary": rep.summary() if not rep.ok else "all 10 hold", "verify_seconds": round(verify_s, 2),
            "db_size_mb": db_mb,
        }
    finally:
        shutil.rmtree(d, ignore_errors=True)


def spread(vals: list[float]) -> dict[str, float]:
    return {"median": round(statistics.median(vals), 3), "min": round(min(vals), 3), "max": round(max(vals), 3)}


def aggregate(runs: list[dict]) -> dict:
    keys = [("throughput_per_s",), ("ingest_per_s",), ("wall_s",), ("end_to_end", "p50_ms"), ("end_to_end", "p95_ms"), ("end_to_end", "p99_ms"),
            ("queue_delay", "p50_ms"), ("queue_delay", "p99_ms"), ("processing", "p50_ms"), ("processing", "p95_ms"), ("processing", "p99_ms"),
            ("rule_eval_cpu", "p50_ms"), ("rule_eval_cpu", "p99_ms"), ("ingest_latency", "p95_ms"), ("error_rate",)]
    out = {}
    for k in keys:
        vals = []
        for r in runs:
            v = r
            for part in k:
                v = v[part]
            if v is not None:
                vals.append(v)
        out[".".join(k)] = spread(vals) if vals else None
    out["all_invariants_ok"] = all(r["invariants_ok"] for r in runs)
    out["all_drained"] = all(r["drained"] for r in runs)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tiers", default="1000,10000")
    ap.add_argument("--profiles", default="max,burst")
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--rate", type=float, default=100.0, help="calls/s for the paced profile")
    ap.add_argument("--tmp", default=None, help="directory for temporary databases (default: system temp)")
    ap.add_argument("--out", default="benchmarks/results/load.json")
    a = ap.parse_args()
    results = {"environment": environment(a.workers), "data": "SIMULATED (src/synth pool A), rules-only evaluation",
               "measured_not_projected": True, "tiers": []}
    for tier in [int(x) for x in a.tiers.split(",")]:
        for profile in a.profiles.split(","):
            runs = []
            for rep in range(a.repeats):
                r = run_once(tier, profile, seed=100 + rep, workers=a.workers, rate=a.rate, tmp_root=a.tmp or tempfile.gettempdir())
                runs.append(r)
                print(f"tier={tier:>6} {profile:5s} rep={rep + 1}: {r['throughput_per_s']:7.1f} calls/s  e2e p50/p95/p99 = "
                      f"{r['end_to_end']['p50_ms']:.0f}/{r['end_to_end']['p95_ms']:.0f}/{r['end_to_end']['p99_ms']:.0f} ms  "
                      f"err={r['error_rate']}  invariants_ok={r['invariants_ok']}", flush=True)
            results["tiers"].append({"n": tier, "profile": profile, "repeats": a.repeats, "aggregate": aggregate(runs), "runs": runs})
            Path(a.out).parent.mkdir(parents=True, exist_ok=True)
            Path(a.out).write_text(json.dumps(results, indent=1), encoding="utf-8", newline="\n")  # incremental save


if __name__ == "__main__":
    main()
