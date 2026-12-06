"""DB-backed policy registry.

Policy versions are immutable: the same version string with different content is rejected, so
`evaluations.policy_version` always identifies exactly one policy body. Exactly one policy is
active (partial unique index). Workers read the active policy per evaluation (cached ~1 s), so
POST /policies changes behaviour for subsequent calls without a restart.
"""

from __future__ import annotations

import threading
import time
from typing import Callable

from sqlalchemy import insert, select, update

from src.audit.log import append, iso
from src.config.policy import Policy
from src.db.engine import Database
from src.db.schema import policies


class PolicyConflict(Exception):
    """Same version string already stored with different content."""


class PolicyStore:
    def __init__(self, db: Database, default: Policy | None = None, ttl: float = 1.0,
                 clock: Callable[[], float] = time.time):
        self.db, self.ttl, self._clock = db, ttl, clock
        self._by_version: dict[str, Policy] = {}
        self._active: Policy | None = None
        self._active_at = 0.0
        self._lock = threading.Lock()
        if default is not None:
            self.ensure_seed(default)

    def ensure_seed(self, default: Policy) -> None:
        with self.db.write() as conn:
            has_active = conn.execute(select(policies.c.version).where(policies.c.active == 1)).first()
            if has_active:
                return
            existing = conn.execute(select(policies.c.content_hash).where(policies.c.version == default.version)).first()
            if existing is None:
                conn.execute(
                    insert(policies).values(
                        version=default.version,
                        content_hash=default.content_hash,
                        body_json=default.canonical_json(),
                        created_at=iso(self._clock()),
                        active=1,
                    )
                )
            else:
                conn.execute(update(policies).where(policies.c.version == default.version).values(active=1))

    def activate(self, policy: Policy, actor: str = "admin") -> None:
        with self.db.write() as conn:
            row = conn.execute(select(policies.c.content_hash).where(policies.c.version == policy.version)).first()
            if row is not None and row.content_hash != policy.content_hash:
                raise PolicyConflict(f"policy version {policy.version!r} already exists with different content")
            conn.execute(update(policies).values(active=0).where(policies.c.active == 1))
            if row is None:
                conn.execute(
                    insert(policies).values(
                        version=policy.version,
                        content_hash=policy.content_hash,
                        body_json=policy.canonical_json(),
                        created_at=iso(self._clock()),
                        active=1,
                    )
                )
            else:
                conn.execute(update(policies).where(policies.c.version == policy.version).values(active=1))
            append(
                conn,
                ts=self._clock(),
                event_type="POLICY_CHANGED",
                policy_version=policy.version,
                actor=actor,
                details={"content_hash": policy.content_hash},
            )
        with self._lock:
            self._by_version[policy.version] = policy
            self._active, self._active_at = policy, self._clock()

    def get_active(self) -> Policy:
        now = self._clock()
        with self._lock:
            if self._active is not None and now - self._active_at < self.ttl:
                return self._active
        with self.db.read() as conn:
            row = conn.execute(select(policies.c.version, policies.c.body_json).where(policies.c.active == 1)).first()
        if row is None:
            raise RuntimeError("no active policy; call ensure_seed()")
        with self._lock:
            if self._active is None or self._active.version != row.version:
                self._active = self._by_version.get(row.version) or Policy.model_validate_json(row.body_json)
                self._by_version[row.version] = self._active
            self._active_at = now
            return self._active

    def get(self, version: str) -> Policy | None:
        with self._lock:
            if version in self._by_version:
                return self._by_version[version]
        with self.db.read() as conn:
            row = conn.execute(select(policies.c.body_json).where(policies.c.version == version)).first()
        if row is None:
            return None
        p = Policy.model_validate_json(row.body_json)
        with self._lock:
            self._by_version[version] = p  # versions are immutable, so caching forever is safe
        return p

    def list_versions(self) -> list[dict]:
        with self.db.read() as conn:
            rows = conn.execute(
                select(policies.c.version, policies.c.content_hash, policies.c.created_at, policies.c.active).order_by(
                    policies.c.created_at
                )
            )
            return [dict(r._mapping) for r in rows]
