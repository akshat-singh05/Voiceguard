"""SQLAlchemy Core schema. Constraints and triggers are the *first* line of defence for the
invariants; src/invariants/checker.py is the second.

Portable to Postgres: only CHECK/UNIQUE/FK/partial-index features are used in the tables;
the append-only triggers below are SQLite DDL and would be re-expressed as PL/pgSQL there.
"""

from __future__ import annotations

from sqlalchemy import (
    CheckConstraint,
    Column,
    Float,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
    text,
)

from src.invariants.definitions import CALL_ROW_STATUSES, JobStatus, Severity

metadata = MetaData()


def _in(col: str, values) -> str:
    return f"{col} IN ({', '.join(repr(v) for v in values)})"


_CALL_STATUS = [s.value for s in CALL_ROW_STATUSES]
_JOB_STATUS = [s.value for s in JobStatus]
_SEVERITY = [s.name for s in Severity]

calls = Table(
    "calls",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("call_id", Text, nullable=False),
    Column("agent_id", Text, nullable=False),
    Column("payload_json", Text, nullable=False),  # canonical JSON of the payload as received
    Column("payload_hash", String(64), nullable=False),  # SHA-256 hex of payload_json
    Column("n_turns", Integer, nullable=False),
    Column("started_at", Text),  # the call's own timestamp (ISO-8601) if supplied
    Column("ingested_at", Text, nullable=False),
    Column("status", Text, nullable=False),
    UniqueConstraint("call_id", name="uq_calls_call_id"),
    CheckConstraint("length(call_id) > 0", name="ck_calls_call_id_nonempty"),
    CheckConstraint("length(payload_hash) = 64", name="ck_calls_hash_len"),
    CheckConstraint(_in("status", _CALL_STATUS), name="ck_calls_status"),
    Index("ix_calls_status", "status"),
    Index("ix_calls_agent", "agent_id"),
    Index("ix_calls_started", "started_at"),
)

# One row per call (UNIQUE call_pk). The "queue" is this table: PENDING rows are claimed with a
# single atomic UPDATE ... RETURNING; LEASED rows whose lease expired are requeued.
jobs = Table(
    "jobs",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("call_pk", Integer, ForeignKey("calls.id"), nullable=False),
    Column("status", Text, nullable=False),
    Column("attempts", Integer, nullable=False, server_default="0"),
    Column("max_attempts", Integer, nullable=False),
    Column("lease_owner", Text),
    Column("lease_token", Text),
    Column("lease_expires_at", Float),
    Column("available_at", Float, nullable=False),
    Column("created_at", Float, nullable=False),
    Column("claimed_at", Float),
    Column("completed_at", Float),
    Column("last_error", Text),
    Column("updated_at", Float, nullable=False),
    UniqueConstraint("call_pk", name="uq_jobs_call_pk"),
    CheckConstraint(_in("status", _JOB_STATUS), name="ck_jobs_status"),
    CheckConstraint(
        "(status = 'LEASED') = (lease_owner IS NOT NULL AND lease_token IS NOT NULL AND lease_expires_at IS NOT NULL)",
        name="ck_jobs_lease_iff_leased",
    ),
    CheckConstraint(
        "status = 'LEASED' OR (lease_owner IS NULL AND lease_token IS NULL AND lease_expires_at IS NULL)",
        name="ck_jobs_no_stale_lease",
    ),
    CheckConstraint("attempts >= 0 AND attempts <= max_attempts", name="ck_jobs_attempts"),
    Index("ix_jobs_claim", "status", "available_at", "id"),
    Index("ix_jobs_lease", "status", "lease_expires_at"),
)

audit_log = Table(
    "audit_log",
    metadata,
    Column("seq", Integer, primary_key=True),
    Column("ts", Float, nullable=False),
    Column("ts_iso", Text, nullable=False),
    Column("event_type", Text, nullable=False),
    Column("call_pk", Integer),  # NULL for events about records that never became a call
    Column("call_id", Text),
    Column("agent_id", Text),
    Column("status_from", Text),
    Column("status_to", Text),
    Column("severity", Text),
    Column("risk_score", Float),
    Column("policy_version", Text),
    Column("method", Text),
    Column("actor", Text),
    Column("error", Text),
    Column("details_json", Text),
    Index("ix_audit_call", "call_pk", "seq"),
    Index("ix_audit_event", "event_type", "seq"),
    Index("ix_audit_ts", "ts"),
    sqlite_autoincrement=True,  # AUTOINCREMENT: seq is never reused (contiguity check, INV-10)
)

evaluations = Table(
    "evaluations",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("call_pk", Integer, ForeignKey("calls.id"), nullable=False),
    Column("audit_id", Integer, ForeignKey("audit_log.seq"), nullable=False),
    Column("policy_version", Text, nullable=False),
    Column("policy_hash", String(64), nullable=False),
    Column("method", Text, nullable=False),
    Column("score", Float, nullable=False),
    Column("severity", Text, nullable=False),
    Column("n_findings", Integer, nullable=False),
    Column("n_critical_det", Integer, nullable=False),  # deterministic (rule) CRITICAL findings
    Column("degraded", Integer, nullable=False),
    Column("conflict", Integer, nullable=False),
    Column("uncertain", Integer, nullable=False),
    Column("review_reason", Text),
    Column("summary", Text),
    Column("semantic_json", Text),
    Column("duration_ms", Float),
    Column("created_at", Float, nullable=False),
    UniqueConstraint("call_pk", name="uq_evaluations_call_pk"),
    CheckConstraint("score >= 0 AND score <= 100", name="ck_eval_score"),
    CheckConstraint(_in("severity", _SEVERITY), name="ck_eval_severity"),
    CheckConstraint("degraded IN (0,1) AND conflict IN (0,1) AND uncertain IN (0,1)", name="ck_eval_flags"),
    CheckConstraint(
        "((degraded = 1 OR conflict = 1 OR uncertain = 1) = (review_reason IS NOT NULL))",
        name="ck_eval_review_reason_iff_flagged",
    ),
    CheckConstraint("n_findings >= 0 AND n_critical_det >= 0 AND n_critical_det <= n_findings", name="ck_eval_counts"),
    Index("ix_eval_severity", "severity"),
    Index("ix_eval_created", "created_at"),
)

violations = Table(
    "violations",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("evaluation_id", Integer, ForeignKey("evaluations.id"), nullable=False),
    Column("call_pk", Integer, ForeignKey("calls.id"), nullable=False),
    Column("audit_id", Integer, ForeignKey("audit_log.seq"), nullable=False),
    Column("category", Text, nullable=False),
    Column("severity", Text, nullable=False),
    Column("source", Text, nullable=False),
    Column("rule_id", Text, nullable=False),
    Column("speaker", Text),
    Column("turn_index", Integer),
    Column("evidence_strength", Float, nullable=False),
    Column("contribution", Float, nullable=False),
    Column("evidence", Text),  # redacted snippet; raw card/ID/OTP digits are never stored here
    Column("detail_json", Text),
    CheckConstraint("source IN ('rule','semantic')", name="ck_viol_source"),
    CheckConstraint(_in("severity", _SEVERITY), name="ck_viol_severity"),
    CheckConstraint("evidence_strength >= 0 AND evidence_strength <= 1", name="ck_viol_strength"),
    Index("ix_viol_call", "call_pk"),
    Index("ix_viol_category", "category"),
    Index("ix_viol_severity", "severity"),
)

rejected_records = Table(
    "rejected_records",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("received_at", Text, nullable=False),
    Column("code", Text, nullable=False),
    Column("reason", Text, nullable=False),
    Column("call_id_guess", Text),
    Column("raw_size", Integer, nullable=False),
    Column("raw_excerpt", Text),  # truncated + digit-redacted
    Column("audit_id", Integer, ForeignKey("audit_log.seq"), nullable=False),
)

policies = Table(
    "policies",
    metadata,
    Column("version", Text, primary_key=True),
    Column("content_hash", String(64), nullable=False),
    Column("body_json", Text, nullable=False),
    Column("created_at", Text, nullable=False),
    Column("active", Integer, nullable=False, server_default="0"),
    CheckConstraint("active IN (0,1)", name="ck_policy_active"),
    Index("ux_policies_single_active", "active", unique=True, sqlite_where=text("active = 1")),
)

# Append-only / immutability triggers (INV-02, INV-10). RAISE(ABORT) rolls back the statement.
TRIGGERS: tuple[str, ...] = (
    """CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
       BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END""",
    """CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
       BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END""",
    """CREATE TRIGGER IF NOT EXISTS calls_payload_immutable
       BEFORE UPDATE OF call_id, agent_id, payload_json, payload_hash, n_turns, ingested_at ON calls
       BEGIN SELECT RAISE(ABORT, 'call payload is immutable'); END""",
    """CREATE TRIGGER IF NOT EXISTS calls_no_delete BEFORE DELETE ON calls
       BEGIN SELECT RAISE(ABORT, 'calls are never deleted'); END""",
    """CREATE TRIGGER IF NOT EXISTS evaluations_no_update BEFORE UPDATE ON evaluations
       BEGIN SELECT RAISE(ABORT, 'evaluations are immutable'); END""",
    """CREATE TRIGGER IF NOT EXISTS evaluations_no_delete BEFORE DELETE ON evaluations
       BEGIN SELECT RAISE(ABORT, 'evaluations are immutable'); END""",
    """CREATE TRIGGER IF NOT EXISTS violations_no_update BEFORE UPDATE ON violations
       BEGIN SELECT RAISE(ABORT, 'violations are immutable'); END""",
    """CREATE TRIGGER IF NOT EXISTS violations_no_delete BEFORE DELETE ON violations
       BEGIN SELECT RAISE(ABORT, 'violations are immutable'); END""",
)

REQUIRED_TRIGGER_NAMES = (
    "audit_no_update",
    "audit_no_delete",
    "calls_payload_immutable",
    "calls_no_delete",
    "evaluations_no_update",
    "evaluations_no_delete",
    "violations_no_update",
    "violations_no_delete",
)
