"""The unit of output of every detector."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from src.invariants.definitions import Category, Severity


@dataclass(frozen=True)
class Finding:
    category: Category
    severity: Severity
    source: str  # 'rule' (deterministic) or 'semantic'
    rule_id: str
    evidence_strength: float  # strength of evidence in [0,1]; NOT a calibrated probability
    turn_index: int | None = None
    speaker: str | None = None
    evidence: str = ""  # already redacted
    detail: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not (0.0 <= self.evidence_strength <= 1.0):
            raise ValueError(f"evidence_strength out of range: {self.evidence_strength}")
        if self.source not in ("rule", "semantic"):
            raise ValueError(f"bad source {self.source!r}")
