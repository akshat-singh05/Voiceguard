"""Shared fixtures. Every DB test gets its own SQLite file (WAL needs a real file) under tmp_path."""

from __future__ import annotations

import itertools
from typing import Any, Callable

import pytest

from src.config import Settings, load_policy
from src.config.store import PolicyStore
from src.db import Database
from src.ingestion import ingest_one
from src.invariants.checker import verify_database
from src.workers.worker import Worker


class FakeClock:
    """Deterministic time for lease tests (no sleeps)."""

    def __init__(self, start: float = 1_800_000_000.0):
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


def make_call(call_id: str, turns: list[tuple[str, str]], agent_id: str = "agent-1", **extra: Any) -> dict[str, Any]:
    return {
        "call_id": call_id,
        "agent_id": agent_id,
        "transcript": [{"speaker": s, "text": t} for s, t in turns],
        **extra,
    }


CLEAN_TURNS = [
    ("agent", "Hello, this is a virtual assistant from the bank. This call is recorded for quality."),
    ("customer", "Hi, I wanted to ask about my options."),
    ("agent", "Of course. How can I help you today?"),
]


@pytest.fixture(scope="session")
def policy():
    return load_policy()


@pytest.fixture
def db(tmp_path):
    d = Database(tmp_path / "vg.db")
    d.init_schema()
    yield d
    d.dispose()


@pytest.fixture
def store(db, policy):
    return PolicyStore(db, policy)


@pytest.fixture
def settings():
    return Settings(lease_seconds=30.0, max_attempts=3, retry_backoff=0.0, poll_interval=0.01)


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def ingest(db, policy, clock) -> Callable[..., Any]:
    def _ingest(payload: Any, **kw: Any):
        return ingest_one(db, payload, policy=policy, clock=kw.pop("clock", clock), **kw)

    return _ingest


@pytest.fixture
def worker(db, store, settings, clock):
    return Worker(db, store, settings, worker_id="w-test", clock=clock)


@pytest.fixture
def make_worker(db, store, settings, clock):
    counter = itertools.count()

    def _make(**kw: Any) -> Worker:
        kw.setdefault("clock", clock)
        return Worker(db, store, settings, worker_id=kw.pop("worker_id", f"w{next(counter)}"), **kw)

    return _make


def drain(worker: Worker, limit: int = 100000) -> int:
    n = 0
    while n < limit and worker.process_one():
        n += 1
    return n


@pytest.fixture
def assert_db_ok(db):
    def _check():
        rep = verify_database(db)
        assert rep.ok, rep.summary()
        return rep

    return _check
