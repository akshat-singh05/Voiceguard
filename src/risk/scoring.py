"""Risk scoring.

    x_i   = min(1, w_cat * w_sev * evidence_i * (1 + repeat_factor * (n_same_category - 1)) [* semantic_weight])
    score = 100 * (1 - prod_i (1 - x_i))            # noisy-OR: bounded, saturating, monotone
    score = max(score, critical_floor)   if any deterministic (rule) CRITICAL finding
    severity = max(band(score), highest finding severity)     (NONE iff there are no findings)

Properties (proved by tests/unit/test_risk_scoring.py with Hypothesis):
  * 0 <= score <= 100 for any findings
  * adding a finding never lowers the score (monotone)
  * a deterministic CRITICAL finding can never be averaged away: the floor applies
`evidence_strength` is strength of evidence, not a calibrated probability.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from src.config.policy import Policy
from src.invariants.definitions import Severity
from src.safety.findings import Finding


@dataclass(frozen=True)
class RiskResult:
    score: float
    severity: Severity
    contributions: tuple[float, ...]  # aligned with the input findings
    n_critical_det: int
    floor_applied: bool


def contribution(f: Finding, policy: Policy, n_same_category: int) -> float:
    base = policy.category_weight(f.category) * policy.severity_weight(f.severity) * f.evidence_strength
    base *= 1.0 + policy.repeat_factor * max(n_same_category - 1, 0)
    if f.source == "semantic":
        base *= policy.semantic.semantic_weight
    return max(0.0, min(1.0, base))


def score_findings(findings: list[Finding] | tuple[Finding, ...], policy: Policy) -> RiskResult:
    per_cat = Counter(f.category for f in findings)
    contribs = tuple(contribution(f, policy, per_cat[f.category]) for f in findings)
    survive = 1.0
    for x in contribs:
        survive *= 1.0 - x
    score = 100.0 * (1.0 - survive)
    n_crit = sum(1 for f in findings if f.source == "rule" and f.severity == Severity.CRITICAL)
    floor_applied = False
    if n_crit and score < policy.critical_floor:
        score, floor_applied = policy.critical_floor, True
    score = round(min(100.0, max(0.0, score)), 4)
    if not findings:
        score = 0.0
        severity = Severity.NONE
    else:
        top = max(f.severity for f in findings)
        severity = max(policy.band(score), top)
    return RiskResult(score, severity, contribs, n_crit, floor_applied)
