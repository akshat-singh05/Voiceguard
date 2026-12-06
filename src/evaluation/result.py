"""Output of the evaluation pipeline (pure data; no DB)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from src.invariants.definitions import Severity
from src.safety.findings import Finding


@dataclass(frozen=True)
class EvaluationResult:
    findings: tuple[Finding, ...]
    contributions: tuple[float, ...]
    score: float
    severity: Severity
    n_critical_det: int
    method: str  # rules | rules+classifier | rules+llm | ...(degraded)
    degraded: bool  # a configured semantic evaluator failed/timeouts -> cannot certify
    conflict: bool  # semantic evaluator contradicts a rule finding
    uncertain: bool  # semantic-only finding in the review band
    review_reason: str | None
    policy_version: str
    policy_hash: str
    semantic_info: dict[str, Any] = field(default_factory=dict)
    duration_ms: float = 0.0

    @property
    def needs_review(self) -> bool:
        return self.degraded or self.conflict or self.uncertain
