"""Runtime (infrastructure) settings from environment variables.

Policy (what counts as a violation, weights, thresholds) lives in config/policy*.json;
Settings is only about how the process runs. Defaults are safe for a single container.
"""

from __future__ import annotations

import os
from dataclasses import dataclass


def _int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


def _float(name: str, default: float) -> float:
    return float(os.environ.get(name, default))


@dataclass(frozen=True)
class Settings:
    db_path: str = "data/voiceguard.db"
    workers: int = 4
    lease_seconds: float = 30.0  # a worker that is silent this long is presumed dead
    max_attempts: int = 3  # claims per job before it is marked FAILED (poison-job guard)
    poll_interval: float = 0.05  # idle worker sleep
    retry_backoff: float = 1.0  # base delay for a retryable failure (x attempts)
    admin_key: str | None = None  # None => admin endpoints are disabled (403)
    synchronous: str = "NORMAL"  # SQLite durability: NORMAL (WAL) or FULL
    busy_timeout_ms: int = 30000

    @classmethod
    def from_env(cls) -> "Settings":
        d = cls()
        return cls(
            db_path=os.environ.get("VG_DB_PATH", d.db_path),
            workers=_int("VG_WORKERS", d.workers),
            lease_seconds=_float("VG_LEASE_SECONDS", d.lease_seconds),
            max_attempts=_int("VG_MAX_ATTEMPTS", d.max_attempts),
            poll_interval=_float("VG_POLL_INTERVAL", d.poll_interval),
            retry_backoff=_float("VG_RETRY_BACKOFF", d.retry_backoff),
            admin_key=os.environ.get("VG_ADMIN_KEY") or None,
            synchronous=os.environ.get("VG_SYNCHRONOUS", d.synchronous).upper(),
            busy_timeout_ms=_int("VG_BUSY_TIMEOUT_MS", d.busy_timeout_ms),
        )
