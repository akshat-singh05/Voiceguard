"""Invariant checker: the SECOND line of defence (DB constraints/triggers are the first).

One set of SQL checks serves two purposes:
  * verify_call(conn, call_pk)  - scoped to one call; used as the PRE-COMMIT GATE inside the
    completion transaction (a failure rolls the whole transaction back).
  * verify_database(db)         - whole-database scan; used by tests, benchmarks and `make run`.

This module imports only sqlalchemy, the config policy model and invariants.definitions: nothing
from api/ or workers/, so it can be tested in isolation.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Callable, Iterable

from sqlalchemy import Connection, text

from src.config.policy import Policy
from src.db.schema import REQUIRED_TRIGGER_NAMES
from src.invariants.definitions import (
    CALL_TO_JOB_STATUS,
    INVARIANT_IDS,
    CallStatus,
    Severity,
    is_legal_transition,
)

MAX_DETAILS_PER_INVARIANT = 25

PolicyLookup = Callable[[str], Policy | None]

_SEV_RANK_SQL = (
    "CASE v.severity WHEN 'INFORMATIONAL' THEN 1 WHEN 'LOW' THEN 2 WHEN 'MEDIUM' THEN 3 "
    "WHEN 'HIGH' THEN 4 WHEN 'CRITICAL' THEN 5 ELSE 0 END"
)


@dataclass(frozen=True)
class InvariantFailure:
    invariant: str
    detail: str
    call_pk: int | None = None
    call_id: str | None = None

    def __str__(self) -> str:
        who = f" call={self.call_id or self.call_pk}" if (self.call_id or self.call_pk) else ""
        return f"{self.invariant}{who}: {self.detail}"


@dataclass
class VerificationReport:
    failures: list[InvariantFailure] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=lambda: {i: 0 for i in INVARIANT_IDS})
    rows_checked: dict[str, int] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not any(self.counts.values())

    def add(self, f: InvariantFailure) -> None:
        self.counts[f.invariant] = self.counts.get(f.invariant, 0) + 1
        if self.counts[f.invariant] <= MAX_DETAILS_PER_INVARIANT:
            self.failures.append(f)

    def summary(self) -> dict:
        return {
            "ok": self.ok,
            "violations_by_invariant": {k: v for k, v in self.counts.items() if v},
            "rows_checked": self.rows_checked,
            "examples": [str(f) for f in self.failures[:10]],
        }


def _scope(col: str, call_pk: int | None) -> tuple[str, dict]:
    return (f" AND {col} = :pk", {"pk": call_pk}) if call_pk is not None else ("", {})


# --------------------------------------------------------------------------- INV-01 / 02
def _inv01(conn: Connection, pk: int | None, rep: VerificationReport) -> None:
    sc, p = _scope("id", pk)
    for r in conn.execute(text(f"SELECT id, call_id FROM calls WHERE length(trim(call_id)) = 0{sc}"), p):
        rep.add(InvariantFailure("INV-01", "empty call_id", r.id, r.call_id))
    if pk is None:
        for r in conn.execute(text("SELECT call_id, COUNT(*) n FROM calls GROUP BY call_id HAVING n > 1")):
            rep.add(InvariantFailure("INV-01", f"call_id appears {r.n} times", None, r.call_id))


def _inv02(conn: Connection, pk: int | None, rep: VerificationReport) -> None:
    sc, p = _scope("id", pk)
    n = 0
    res = conn.execute(text(f"SELECT id, call_id, payload_json, payload_hash FROM calls WHERE 1=1{sc}"), p)
    for r in res.yield_per(2000):
        n += 1
        if hashlib.sha256(r.payload_json.encode("ascii", "replace")).hexdigest() != r.payload_hash:
            rep.add(InvariantFailure("INV-02", "payload_hash != SHA-256(payload_json)", r.id, r.call_id))
    rep.rows_checked["INV-02"] = n
    if pk is None:
        names = {r.name for r in conn.execute(text("SELECT name FROM sqlite_master WHERE type='trigger'"))}
        for t in ("calls_payload_immutable", "calls_no_delete"):
            if t not in names:
                rep.add(InvariantFailure("INV-02", f"missing immutability trigger {t}"))


# --------------------------------------------------------------------------- INV-03
def _inv03(conn: Connection, pk: int | None, rep: VerificationReport) -> None:
    sc, p = _scope("c.id", pk)
    for r in conn.execute(
        text(f"SELECT c.id, c.call_id FROM calls c LEFT JOIN jobs j ON j.call_pk = c.id WHERE j.id IS NULL{sc}"), p
    ):
        rep.add(InvariantFailure("INV-03", "call has no job", r.id, r.call_id))
    for r in conn.execute(text(f"SELECT c.id, c.call_id FROM calls c WHERE c.status = 'RECEIVED'{sc}"), p):
        rep.add(InvariantFailure("INV-03", "call resting in RECEIVED (ingest was not atomic)", r.id, r.call_id))
    if pk is None:
        for r in conn.execute(
            text("SELECT j.id, j.call_pk FROM jobs j LEFT JOIN calls c ON c.id = j.call_pk WHERE c.id IS NULL")
        ):
            rep.add(InvariantFailure("INV-03", f"job {r.id} has no call", r.call_pk))


# --------------------------------------------------------------------------- INV-04
def _inv04(conn: Connection, pk: int | None, rep: VerificationReport) -> None:
    sc, p = _scope("call_pk", pk)
    last_to: dict[int, str | None] = {}
    prev_pk: int | None = None
    prev_to: str | None = None
    res = conn.execute(
        text(
            "SELECT call_pk, seq, status_from, status_to FROM audit_log "
            f"WHERE event_type = 'TRANSITION' AND call_pk IS NOT NULL{sc} ORDER BY call_pk, seq"
        ),
        p,
    )
    n = 0
    for r in res.yield_per(5000):
        n += 1
        if r.call_pk != prev_pk:
            prev_pk, prev_to = r.call_pk, None  # a new call must start from the birth pseudo-state
        if r.status_from != prev_to:
            rep.add(InvariantFailure("INV-04", f"seq {r.seq}: from={r.status_from} but previous state was {prev_to}", r.call_pk))
        elif not is_legal_transition(r.status_from, r.status_to):
            rep.add(InvariantFailure("INV-04", f"seq {r.seq}: illegal {r.status_from} -> {r.status_to}", r.call_pk))
        prev_to = r.status_to
        last_to[r.call_pk] = r.status_to
    rep.rows_checked["INV-04"] = n
    sc2, p2 = _scope("id", pk)
    for r in conn.execute(text(f"SELECT id, call_id, status FROM calls WHERE 1=1{sc2}"), p2):
        if last_to.get(r.id) != r.status:
            rep.add(InvariantFailure("INV-04", f"status {r.status} != last audited state {last_to.get(r.id)}", r.id, r.call_id))


# --------------------------------------------------------------------------- INV-05
_PAIRS = " OR ".join(f"(c.status = '{c.value}' AND j.status = '{j.value}')" for c, j in CALL_TO_JOB_STATUS.items())


def _inv05(conn: Connection, pk: int | None, rep: VerificationReport) -> None:
    sc, p = _scope("c.id", pk)
    for r in conn.execute(
        text(
            "SELECT c.id, c.call_id, c.status cs, j.status js FROM calls c JOIN jobs j ON j.call_pk = c.id "
            f"WHERE NOT ({_PAIRS}){sc}"
        ),
        p,
    ):
        rep.add(InvariantFailure("INV-05", f"call {r.cs} but job {r.js}", r.id, r.call_id))
    sc, p = _scope("j.call_pk", pk)
    for r in conn.execute(
        text(
            "SELECT j.call_pk, j.id FROM jobs j WHERE j.status = 'LEASED' AND "
            f"(j.lease_owner IS NULL OR j.lease_token IS NULL OR j.lease_expires_at IS NULL){sc}"
        ),
        p,
    ):
        rep.add(InvariantFailure("INV-05", f"LEASED job {r.id} without full lease", r.call_pk))


# --------------------------------------------------------------------------- INV-06
def _inv06(conn: Connection, pk: int | None, rep: VerificationReport) -> None:
    sc, p = _scope("c.id", pk)
    for r in conn.execute(
        text(
            "SELECT c.id, c.call_id, c.status, COUNT(e.id) n FROM calls c LEFT JOIN evaluations e ON e.call_pk = c.id "
            f"WHERE 1=1{sc} GROUP BY c.id HAVING "
            "(c.status IN ('COMPLETED','NEEDS_REVIEW') AND n != 1) OR (c.status NOT IN ('COMPLETED','NEEDS_REVIEW') AND n != 0)"
        ),
        p,
    ):
        rep.add(InvariantFailure("INV-06", f"status {r.status} with {r.n} evaluations", r.id, r.call_id))


# --------------------------------------------------------------------------- INV-07 / 08
def _eval_rows(conn: Connection, pk: int | None):
    sc, p = _scope("e.call_pk", pk)
    return conn.execute(
        text(
            "SELECT e.id eid, e.call_pk, e.score, e.severity, e.n_findings, e.n_critical_det, e.policy_version, "
            f"COUNT(v.id) nv, COALESCE(MAX({_SEV_RANK_SQL}), 0) max_sev, "
            "COALESCE(SUM(CASE WHEN v.severity = 'CRITICAL' AND v.source = 'rule' THEN 1 ELSE 0 END), 0) ncrit "
            "FROM evaluations e LEFT JOIN violations v ON v.evaluation_id = e.id "
            f"WHERE 1=1{sc} GROUP BY e.id"
        ),
        p,
    )


def _inv07_08(conn: Connection, pk: int | None, rep: VerificationReport, lookup: PolicyLookup) -> None:
    n = 0
    for r in _eval_rows(conn, pk):
        n += 1
        policy = lookup(r.policy_version)
        if policy is None:
            rep.add(InvariantFailure("INV-07", f"unknown policy version {r.policy_version}", r.call_pk))
            continue
        if not (0.0 <= r.score <= 100.0):
            rep.add(InvariantFailure("INV-07", f"score {r.score} out of [0,100]", r.call_pk))
        if r.n_findings == 0 and r.score != 0:
            rep.add(InvariantFailure("INV-07", f"no findings but score {r.score}", r.call_pk))
        expected = max(policy.band(r.score) if r.n_findings > 0 else Severity.NONE, Severity(r.max_sev))
        if Severity[r.severity] != expected:
            rep.add(InvariantFailure("INV-07", f"severity {r.severity} != expected {expected.name}", r.call_pk))
        if r.nv != r.n_findings:
            rep.add(InvariantFailure("INV-08", f"{r.nv} violation rows but evaluation recorded {r.n_findings} findings", r.call_pk))
        if r.ncrit != r.n_critical_det:
            rep.add(InvariantFailure("INV-08", f"{r.ncrit} critical rule rows but evaluation recorded {r.n_critical_det}", r.call_pk))
        if r.n_critical_det > 0:
            if r.score < policy.critical_floor:
                rep.add(InvariantFailure("INV-08", f"critical finding but score {r.score} < floor {policy.critical_floor}", r.call_pk))
            if r.severity != "CRITICAL":
                rep.add(InvariantFailure("INV-08", f"critical finding but severity {r.severity}", r.call_pk))
    rep.rows_checked["INV-07"] = n
    sc, p = _scope("v.call_pk", pk)
    for r in conn.execute(
        text(
            "SELECT v.id, v.call_pk FROM violations v JOIN evaluations e ON e.id = v.evaluation_id "
            f"WHERE v.call_pk != e.call_pk{sc}"
        ),
        p,
    ):
        rep.add(InvariantFailure("INV-08", f"violation {r.id} points at another call's evaluation", r.call_pk))


# --------------------------------------------------------------------------- INV-09
def _inv09(conn: Connection, pk: int | None, rep: VerificationReport) -> None:
    sc, p = _scope("c.id", pk)
    for r in conn.execute(
        text(
            "SELECT c.id, c.call_id FROM calls c JOIN evaluations e ON e.call_pk = c.id WHERE c.status = 'COMPLETED' "
            f"AND (e.degraded = 1 OR e.conflict = 1 OR e.uncertain = 1 OR e.review_reason IS NOT NULL){sc}"
        ),
        p,
    ):
        rep.add(InvariantFailure("INV-09", "COMPLETED despite degraded/conflict/uncertain evaluation", r.id, r.call_id))
    for r in conn.execute(
        text(
            "SELECT c.id, c.call_id FROM calls c JOIN evaluations e ON e.call_pk = c.id WHERE c.status = 'NEEDS_REVIEW' "
            f"AND e.review_reason IS NULL{sc}"
        ),
        p,
    ):
        rep.add(InvariantFailure("INV-09", "NEEDS_REVIEW without a recorded reason", r.id, r.call_id))
    for r in conn.execute(
        text(
            "SELECT c.id, c.call_id FROM calls c JOIN jobs j ON j.call_pk = c.id WHERE c.status = 'FAILED' "
            f"AND (j.last_error IS NULL OR j.last_error = ''){sc}"
        ),
        p,
    ):
        rep.add(InvariantFailure("INV-09", "FAILED without recorded error info", r.id, r.call_id))


# --------------------------------------------------------------------------- INV-10
def _inv10(conn: Connection, pk: int | None, rep: VerificationReport) -> None:
    for tbl, alias in (("evaluations", "e"), ("violations", "v")):
        sc, p = _scope(f"{alias}.call_pk", pk)
        for r in conn.execute(
            text(
                f"SELECT {alias}.id, {alias}.call_pk FROM {tbl} {alias} LEFT JOIN audit_log a ON a.seq = {alias}.audit_id "
                f"WHERE (a.seq IS NULL OR a.call_pk != {alias}.call_pk OR a.event_type != 'EVALUATION_COMMITTED'){sc}"
            ),
            p,
        ):
            rep.add(InvariantFailure("INV-10", f"{tbl[:-1]} {r.id} lacks a matching EVALUATION_COMMITTED audit row", r.call_pk))
    if pk is None:
        cnt, lo, hi = conn.execute(text("SELECT COUNT(*), MIN(seq), MAX(seq) FROM audit_log")).one()
        if cnt and hi - lo + 1 != cnt:
            rep.add(InvariantFailure("INV-10", f"audit_log sequence has gaps: count={cnt} min={lo} max={hi}"))
        names = {r.name for r in conn.execute(text("SELECT name FROM sqlite_master WHERE type='trigger'"))}
        for t in REQUIRED_TRIGGER_NAMES:
            if t not in names:
                rep.add(InvariantFailure("INV-10", f"missing append-only trigger {t}"))


# --------------------------------------------------------------------------- public API
def _db_policy_lookup(conn: Connection) -> PolicyLookup:
    cache: dict[str, Policy | None] = {}

    def lookup(version: str) -> Policy | None:
        if version not in cache:
            row = conn.execute(text("SELECT body_json FROM policies WHERE version = :v"), {"v": version}).first()
            cache[version] = Policy.model_validate_json(row.body_json) if row else None
        return cache[version]

    return lookup


def _run(conn: Connection, pk: int | None, lookup: PolicyLookup | None, only: Iterable[str] | None) -> VerificationReport:
    rep = VerificationReport()
    lookup = lookup or _db_policy_lookup(conn)
    want = set(only) if only else set(INVARIANT_IDS)
    if "INV-01" in want:
        _inv01(conn, pk, rep)
    if "INV-02" in want:
        _inv02(conn, pk, rep)
    if "INV-03" in want:
        _inv03(conn, pk, rep)
    if "INV-04" in want:
        _inv04(conn, pk, rep)
    if "INV-05" in want:
        _inv05(conn, pk, rep)
    if "INV-06" in want:
        _inv06(conn, pk, rep)
    if want & {"INV-07", "INV-08"}:
        _inv07_08(conn, pk, rep, lookup)
    if "INV-09" in want:
        _inv09(conn, pk, rep)
    if "INV-10" in want:
        _inv10(conn, pk, rep)
    return rep


def verify_call(
    conn: Connection, call_pk: int, lookup: PolicyLookup | None = None, only: Iterable[str] | None = None
) -> list[InvariantFailure]:
    """Pre-commit gate: check every invariant for one call inside the caller's transaction."""
    rep = _run(conn, call_pk, lookup, only)
    return list(rep.failures)


def verify_database(db, lookup: PolicyLookup | None = None) -> VerificationReport:
    """Scan the whole database in one read snapshot. `db` is a src.db.Database."""
    with db.read() as conn:
        return _run(conn, None, lookup, None)
