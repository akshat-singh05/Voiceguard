"""SQLite engine wrapper.

Why BEGIN IMMEDIATE: SQLite has one writer at a time. A deferred transaction that reads and then
tries to write can fail with SQLITE_BUSY *immediately* (a read->write lock upgrade cannot wait
without risking deadlock). Taking the write lock at BEGIN lets busy_timeout queue writers fairly,
and it is what makes "check-then-insert" sequences (dedupe, claim) race-free: the second writer
only starts after the first has committed, so it sees the first one's rows.
"""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from sqlalchemy import Connection, create_engine, event
from sqlalchemy.engine import Engine

from src.db.schema import TRIGGERS, metadata


class Database:
    def __init__(
        self,
        path: str | Path,
        *,
        synchronous: str = "NORMAL",
        busy_timeout_ms: int = 30000,
        pool_size: int = 32,
    ):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._synchronous = synchronous if synchronous in ("NORMAL", "FULL") else "NORMAL"
        self._busy = int(busy_timeout_ms)
        self.engine: Engine = create_engine(
            f"sqlite:///{self.path}",
            connect_args={"check_same_thread": False, "timeout": self._busy / 1000.0},
            pool_size=pool_size,
            max_overflow=pool_size,
            pool_pre_ping=False,
        )
        self._install_events()

    def _install_events(self) -> None:
        synchronous, busy = self._synchronous, self._busy

        @event.listens_for(self.engine, "connect")
        def _on_connect(dbapi_conn, _record):  # noqa: ANN001
            # Take transaction control away from pysqlite so BEGIN is exactly what we emit.
            dbapi_conn.isolation_level = None
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute(f"PRAGMA synchronous={synchronous}")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute(f"PRAGMA busy_timeout={busy}")
            cur.close()

        @event.listens_for(self.engine, "begin")
        def _on_begin(conn: Connection) -> None:
            if conn.get_execution_options().get("vg_write", True):
                conn.exec_driver_sql("BEGIN IMMEDIATE")
            else:
                conn.exec_driver_sql("BEGIN")

    def init_schema(self) -> None:
        metadata.create_all(self.engine)
        with self.write() as conn:
            for ddl in TRIGGERS:
                conn.exec_driver_sql(ddl)

    @contextmanager
    def write(self) -> Iterator[Connection]:
        """One write transaction (BEGIN IMMEDIATE ... COMMIT). Exceptions roll everything back."""
        with self.engine.connect().execution_options(vg_write=True) as conn:
            with conn.begin():
                yield conn

    @contextmanager
    def read(self) -> Iterator[Connection]:
        """A consistent read snapshot (deferred BEGIN; WAL readers never block the writer)."""
        with self.engine.connect().execution_options(vg_write=False) as conn:
            with conn.begin():
                yield conn

    def dispose(self) -> None:
        self.engine.dispose()
