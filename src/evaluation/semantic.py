"""Contract between the pipeline and any semantic (non-rule) evaluator.

An evaluator returns per-category *assertions with a confidence*. Confidence here is strength of
evidence reported by the evaluator, NOT a calibrated probability.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, Sequence

from src.invariants.definitions import Category
from src.safety.findings import Finding


class SemanticError(Exception):
    """Base class: the evaluator could not produce a trustworthy verdict."""


class SemanticTimeout(SemanticError):
    pass


class SemanticUnavailable(SemanticError):
    """Transport/API failure."""


class SemanticInvalidOutput(SemanticError):
    """Output was not valid JSON or did not match the strict schema."""


@dataclass(frozen=True)
class SemanticFinding:
    category: Category
    confidence: float
    turn_index: int | None = None
    rationale: str = ""


@dataclass(frozen=True)
class SemanticVerdict:
    name: str
    findings: tuple[SemanticFinding, ...] = ()  # categories asserted PRESENT
    absent: dict[Category, float] = field(default_factory=dict)  # categories asserted ABSENT -> confidence
    overall_confidence: float = 1.0
    meta: dict[str, Any] = field(default_factory=dict)


class SemanticEvaluator(Protocol):
    name: str

    def evaluate(self, turns: Sequence[Any], rule_findings: Sequence[Finding]) -> SemanticVerdict: ...
