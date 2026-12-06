"""Worker and in-process worker pool.

One iteration = claim (tx1) -> evaluate (no DB transaction held; may be slow) -> complete (tx2).
Holding no transaction during evaluation is what lets N workers share one SQLite writer: the write
lock is held only for the two short transactions, never for the (possibly slow) semantic call.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections import Counter
from typing import Callable, Sequence

from src.config.policy import LimitsCfg, Policy
from src.config.settings import Settings
from src.config.store import PolicyStore
from src.db.engine import Database
from src.evaluation.pipeline import evaluate_call
from src.evaluation.rule_engine import RuleEngine
from src.evaluation.semantic import SemanticEvaluator
from src.ingestion.models import parse_payload
from src.workers.queue import (
    Claim,
    InvariantBreach,
    LeaseLost,
    claim_next,
    complete,
    fail_job,
    record_breach,
)

log = logging.getLogger("voiceguard.worker")

# Payloads were validated against the policy limits at ingest time; re-parsing must not re-reject
# them just because a later policy tightened the limits.
_ADMITTED = LimitsCfg(max_payload_bytes=10**9, max_turns=10**7, max_turn_chars=10**8)


class Metrics:
    """Thread-safe in-process counters (DB-derived metrics are the source of truth across restarts)."""

    def __init__(self) -> None:
        self._c: Counter = Counter()
        self._lock = threading.Lock()

    def inc(self, key: str, n: int = 1) -> None:
        with self._lock:
            self._c[key] += n

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return dict(self._c)


class Worker:
    def __init__(
        self,
        db: Database,
        store: PolicyStore,
        settings: Settings,
        *,
        worker_id: str,
        semantic: Sequence[SemanticEvaluator] = (),
        metrics: Metrics | None = None,
        clock: Callable[[], float] = time.time,
        fault: Callable[[str], None] | None = None,
    ):
        self.db, self.store, self.settings, self.worker_id = db, store, settings, worker_id
        self.semantic, self.metrics, self.clock, self.fault = tuple(semantic), metrics or Metrics(), clock, fault
        self._engines: dict[str, RuleEngine] = {}

    def _engine(self, policy: Policy) -> RuleEngine:
        eng = self._engines.get(policy.content_hash)
        if eng is None:
            eng = self._engines[policy.content_hash] = RuleEngine(policy)
            if len(self._engines) > 8:  # bounded: old policy versions fall out
                self._engines.pop(next(iter(self._engines)))
        return eng

    def process_one(self) -> bool:
        """Process at most one job. Returns True if a job was claimed (whatever its outcome)."""
        claim = claim_next(self.db, self.worker_id, lease_seconds=self.settings.lease_seconds, clock=self.clock)
        if claim is None:
            return False
        self.metrics.inc("claimed")
        try:
            result = self._evaluate(claim)
        except Exception as e:  # evaluation crashed: retry, then fail closed (never "clean")
            self.metrics.inc("eval_errors")
            self._release(claim, f"evaluation error: {type(e).__name__}: {e}", retryable=True)
            return True
        try:
            final = complete(self.db, claim, result, lookup=self.store.get, clock=self.clock, fault=self.fault)
            self.metrics.inc(final.value.lower())
        except LeaseLost:
            self.metrics.inc("lease_lost")  # another worker owns it now; we committed nothing
        except InvariantBreach as b:
            self.metrics.inc("invariant_breach")
            log.error("invariant breach on %s: %s", claim.call_id, b)
            record_breach(self.db, claim, b, clock=self.clock)
        except Exception as e:  # e.g. DB error mid-transaction: tx rolled back, nothing half-committed
            self.metrics.inc("commit_errors")
            self._release(claim, f"commit error: {type(e).__name__}: {e}", retryable=True)
        return True

    def _evaluate(self, claim: Claim):
        policy = self.store.get_active()
        parsed = parse_payload(json.loads(claim.payload_json), _ADMITTED)
        return evaluate_call(parsed.turns, self._engine(policy), policy, self.semantic)

    def _release(self, claim: Claim, error: str, *, retryable: bool) -> None:
        try:
            outcome = fail_job(
                self.db, claim, error, retryable=retryable, backoff=self.settings.retry_backoff, clock=self.clock
            )
            self.metrics.inc(outcome.lower())
        except Exception:
            # DB unavailable even for the release: the lease will expire and the reaper requeues it.
            log.exception("could not release job %s; relying on lease expiry", claim.job_id)
            self.metrics.inc("release_failed")


class WorkerPool:
    def __init__(self, workers: list[Worker], poll_interval: float = 0.05):
        self.workers, self.poll = workers, poll_interval
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        self._stop.clear()
        for w in self.workers:
            th = threading.Thread(target=self._loop, args=(w,), name=w.worker_id, daemon=True)
            th.start()
            self._threads.append(th)

    def _loop(self, w: Worker) -> None:
        while not self._stop.is_set():
            try:
                did = w.process_one()
            except Exception:
                log.exception("worker %s iteration failed", w.worker_id)
                did = False
                self._stop.wait(0.5)
            if not did:
                self._stop.wait(self.poll)

    def stop(self, timeout: float = 10.0) -> None:
        self._stop.set()
        for th in self._threads:
            th.join(timeout)
        self._threads.clear()

    def drain(self, db: Database, timeout: float = 600.0, interval: float = 0.05) -> bool:
        """Block until no PENDING/LEASED jobs remain (or timeout). Returns True if drained."""
        from sqlalchemy import text

        deadline = time.time() + timeout
        while time.time() < deadline:
            with db.read() as conn:
                n = conn.execute(text("SELECT COUNT(*) FROM jobs WHERE status IN ('PENDING','LEASED')")).scalar_one()
            if n == 0:
                return True
            time.sleep(interval)
        return False


def build_pool(
    db: Database,
    store: PolicyStore,
    settings: Settings,
    *,
    semantic: Sequence[SemanticEvaluator] = (),
    n_workers: int | None = None,
    metrics: Metrics | None = None,
) -> tuple[WorkerPool, Metrics]:
    m = metrics or Metrics()
    n = n_workers if n_workers is not None else settings.workers
    workers = [
        Worker(db, store, settings, worker_id=f"w{i}", semantic=semantic, metrics=m) for i in range(n)
    ]
    return WorkerPool(workers, settings.poll_interval), m
