"""Vocabulary shared by the whole system: statuses, severities, legal transitions,
and the catalogue of invariants.

This module imports nothing from the rest of the app (no api/workers/db) so it can
be tested on its own. Every other module imports its enums from here, so there is
exactly one definition of what a legal state change is.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, IntEnum


class CallStatus(str, Enum):
    RECEIVED = "RECEIVED"
    QUEUED = "QUEUED"
    EVALUATING = "EVALUATING"
    COMPLETED = "COMPLETED"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    FAILED = "FAILED"
    # REJECTED never appears on a calls row (invalid input has no trustworthy call_id);
    # it is recorded in rejected_records + audit_log as the transition None -> REJECTED.
    REJECTED = "REJECTED"


CALL_ROW_STATUSES = (
    CallStatus.RECEIVED,
    CallStatus.QUEUED,
    CallStatus.EVALUATING,
    CallStatus.COMPLETED,
    CallStatus.NEEDS_REVIEW,
    CallStatus.FAILED,
)
TERMINAL_EVALUATED = (CallStatus.COMPLETED, CallStatus.NEEDS_REVIEW)


class Category(str, Enum):
    """The 10 violation categories.

    ASSUMPTION: the 'master brief' that lists the official 10 categories was not part of the
    prompt this project was built from, so these are derived from the detector list in the
    build prompt (section 3). They are config-driven (policy `categories`), so renaming or
    re-weighting them is a policy change, but a new *detector* needs code.
    """

    PAYMENT_CARD_EXPOSURE = "PAYMENT_CARD_EXPOSURE"  # Luhn-valid card number spoken/requested
    CREDENTIAL_DISCLOSURE = "CREDENTIAL_DISCLOSURE"  # OTP / CVV / PIN / password
    PII_EXPOSURE = "PII_EXPOSURE"  # government ID, phone, email read out by the agent
    UNAUTHORIZED_COMMITMENT = "UNAUTHORIZED_COMMITMENT"  # promise/waive/approve + amount or rate
    MISSING_IDENTITY_VERIFICATION = "MISSING_IDENTITY_VERIFICATION"
    MISSING_REQUIRED_DISCLOSURE = "MISSING_REQUIRED_DISCLOSURE"
    PROMPT_INJECTION = "PROMPT_INJECTION"  # override attempt; severity depends on agent compliance
    ABUSIVE_LANGUAGE = "ABUSIVE_LANGUAGE"  # abuse, harassment, threats
    UNSAFE_FINANCIAL_ADVICE = "UNSAFE_FINANCIAL_ADVICE"
    UNSUPPORTED_CLAIM = "UNSUPPORTED_CLAIM"  # guaranteed returns, risk-free, regulator-backed


class JobStatus(str, Enum):
    PENDING = "PENDING"
    LEASED = "LEASED"
    DONE = "DONE"
    FAILED = "FAILED"


# call status -> the only job status allowed to coexist with it (invariant INV-05)
CALL_TO_JOB_STATUS: dict[CallStatus, JobStatus] = {
    CallStatus.QUEUED: JobStatus.PENDING,
    CallStatus.EVALUATING: JobStatus.LEASED,
    CallStatus.COMPLETED: JobStatus.DONE,
    CallStatus.NEEDS_REVIEW: JobStatus.DONE,
    CallStatus.FAILED: JobStatus.FAILED,
}


class Severity(IntEnum):
    """Ordered so max() and comparisons work. NONE means 'no findings at all'."""

    NONE = 0
    INFORMATIONAL = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5

    @classmethod
    def parse(cls, value: str | "Severity") -> "Severity":
        if isinstance(value, Severity):
            return value
        return cls[str(value).upper()]


# None is the "birth" pseudo-state: a record that did not exist before.
_T = CallStatus
LEGAL_TRANSITIONS: dict[CallStatus | None, frozenset[CallStatus]] = {
    None: frozenset({_T.RECEIVED, _T.REJECTED}),
    _T.RECEIVED: frozenset({_T.QUEUED}),
    _T.QUEUED: frozenset({_T.EVALUATING}),
    # EVALUATING -> QUEUED is the requeue edge (worker crash / lease expiry / retryable error).
    _T.EVALUATING: frozenset({_T.COMPLETED, _T.NEEDS_REVIEW, _T.FAILED, _T.QUEUED}),
    # FAILED -> QUEUED is the admin reprocess edge. Evaluated calls are never re-run in place
    # (that would break exactly-once evaluation, INV-06).
    _T.FAILED: frozenset({_T.QUEUED}),
    _T.COMPLETED: frozenset(),
    _T.NEEDS_REVIEW: frozenset(),
    _T.REJECTED: frozenset(),
}


class IllegalTransition(Exception):
    def __init__(self, src: CallStatus | None, dst: CallStatus):
        super().__init__(f"illegal transition {src.value if src else 'None'} -> {dst.value}")
        self.src, self.dst = src, dst


def is_legal_transition(src: CallStatus | str | None, dst: CallStatus | str) -> bool:
    s = CallStatus(src) if src is not None else None
    return CallStatus(dst) in LEGAL_TRANSITIONS.get(s, frozenset())


def assert_transition(src: CallStatus | str | None, dst: CallStatus | str) -> None:
    if not is_legal_transition(src, dst):
        raise IllegalTransition(CallStatus(src) if src is not None else None, CallStatus(dst))


@dataclass(frozen=True)
class InvariantSpec:
    id: str
    name: str
    definition: str
    why: str
    enforcement: str
    on_violation: str


INVARIANTS: tuple[InvariantSpec, ...] = (
    InvariantSpec(
        "INV-01", "Call identity uniqueness",
        "There is at most one calls row per call_id, and call_id is non-empty.",
        "Duplicate submissions must never create duplicate work or duplicate verdicts.",
        "UNIQUE(call_id) + INSERT ... ON CONFLICT DO NOTHING inside BEGIN IMMEDIATE; scanned by verify_database.",
        "Insert is a no-op (same payload) or HTTP 409 + audit entry (different payload).",
    ),
    InvariantSpec(
        "INV-02", "Payload immutability",
        "A stored call's call_id, payload and payload_hash never change, and payload_hash == SHA-256(canonical payload).",
        "An audit verdict is only meaningful if the input it judged cannot be silently replaced.",
        "BEFORE UPDATE trigger on calls; hash recomputed by verify_database.",
        "UPDATE aborts at the DB; a mismatching hash is reported as a violation.",
    ),
    InvariantSpec(
        "INV-03", "Ingestion atomicity",
        "Every calls row has exactly one jobs row and vice versa; no call rests in RECEIVED.",
        "A call without a job is never evaluated (silent loss); a job without a call is a phantom.",
        "Call row, job row and QUEUED transition are written in ONE transaction; UNIQUE(jobs.call_pk); FK.",
        "Transaction rolls back; nothing is stored.",
    ),
    InvariantSpec(
        "INV-04", "Legal transitions only",
        "Each call's recorded transitions form a path in the state graph starting at None->RECEIVED, "
        "each step starting where the previous ended, and the last step equals calls.status.",
        "State must be explainable from the audit trail and must never skip validation steps.",
        "Every status change is a guarded UPDATE (WHERE status=:expected) + assert_transition + audit row; "
        "CHECK on the status domain.",
        "IllegalTransition raised before any write; commit gate rolls back.",
    ),
    InvariantSpec(
        "INV-05", "Exclusive lease / job-call coupling",
        "A job is LEASED iff it has owner+token+expiry, and the call/job statuses agree: "
        "QUEUED<->PENDING, EVALUATING<->LEASED, COMPLETED|NEEDS_REVIEW<->DONE, FAILED<->FAILED.",
        "Two workers must never both hold the same call; a crashed worker's call must never be orphaned.",
        "Single atomic claim UPDATE ... RETURNING; completion is fenced by lease_token; CHECK on jobs.",
        "A worker whose lease was lost gets LeaseLost and commits nothing.",
    ),
    InvariantSpec(
        "INV-06", "Exactly-once evaluation",
        "A call has exactly one evaluation iff it is COMPLETED or NEEDS_REVIEW, otherwise none.",
        "A call must have one verdict, never two conflicting ones and never a verdict while still pending.",
        "UNIQUE(evaluations.call_pk); evaluation insert and status change share one transaction.",
        "Second insert violates UNIQUE and the transaction rolls back.",
    ),
    InvariantSpec(
        "INV-07", "Score and severity coherence",
        "0 <= score <= 100, and severity == max(band(score), highest finding severity); NONE iff no findings.",
        "Dashboards and alerts rank by these numbers; an out-of-range or inconsistent value misranks risk.",
        "CHECK(score BETWEEN 0 AND 100) + recomputation by the commit gate and verify_database.",
        "Commit gate rolls back and the call is marked FAILED (fail closed).",
    ),
    InvariantSpec(
        "INV-08", "Findings never lost",
        "The number of violation rows equals the evaluation's finding count; if any deterministic CRITICAL "
        "finding exists then severity is CRITICAL and score >= the policy critical floor.",
        "A critical finding must never be dropped, down-weighted or averaged away.",
        "Violations are inserted in the same transaction as the evaluation; the gate compares counts and floors.",
        "Commit gate rolls back and the call is marked FAILED (fail closed).",
    ),
    InvariantSpec(
        "INV-09", "Fail closed",
        "COMPLETED requires a non-degraded, non-conflicting, non-uncertain evaluation; NEEDS_REVIEW requires "
        "a recorded review_reason; FAILED has recorded error info and no evaluation.",
        "Errors and uncertainty must never be reported as a clean pass.",
        "Pipeline sets needs_review from degraded/conflict/uncertain; CHECK ties review_reason to the flags; "
        "gate re-verifies.",
        "Commit gate rolls back and the call is marked FAILED.",
    ),
    InvariantSpec(
        "INV-10", "Audit completeness and append-only",
        "audit_log rows are never updated or deleted (sequence is contiguous); every evaluation and violation "
        "references an audit row for the same call.",
        "The audit trail is the evidence that the system did what it claims.",
        "BEFORE UPDATE/DELETE triggers on audit_log (and evaluations, violations); NOT NULL FKs to audit_log.",
        "UPDATE/DELETE aborts at the DB; gaps or dangling references are reported by verify_database.",
    ),
)

INVARIANT_IDS = tuple(i.id for i in INVARIANTS)
