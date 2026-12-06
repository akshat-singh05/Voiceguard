"""evaluate_call: rules (authority) + optional semantic evaluators -> one EvaluationResult.

Fail-closed combination rules (each covered by tests/unit/test_pipeline.py):
  * Rule findings are always kept. A semantic evaluator can ADD findings, never remove or lower them.
  * Semantic-only findings: confidence >= accept -> recorded (severity capped below CRITICAL);
    review <= confidence < accept -> `uncertain` -> NEEDS_REVIEW (not recorded as a violation).
  * If an evaluator asserts "category absent" with confidence >= clean_confidence while the rules
    found it -> `conflict` -> NEEDS_REVIEW. The rule finding stays; nothing is silently resolved.
  * Any evaluator failure (timeout, bad JSON, wrong schema, transport) -> `degraded` -> NEEDS_REVIEW
    when policy.semantic.required_when_configured, never a clean COMPLETED.
"""

from __future__ import annotations

import time
from typing import Any, Sequence

from src.config.policy import Policy
from src.evaluation.result import EvaluationResult
from src.evaluation.rule_engine import RuleEngine
from src.evaluation.semantic import SemanticError, SemanticEvaluator
from src.invariants.definitions import Severity
from src.risk.scoring import score_findings
from src.safety.findings import Finding


def evaluate_call(
    turns: Sequence[Any],
    engine: RuleEngine,
    policy: Policy,
    semantic: Sequence[SemanticEvaluator] = (),
) -> EvaluationResult:
    t0 = time.perf_counter()
    rule_findings = engine.evaluate(turns)
    findings: list[Finding] = list(rule_findings)
    rule_cats = {f.category for f in rule_findings if f.severity >= Severity.LOW}
    sem = policy.semantic
    degraded = conflict = uncertain = False
    reasons: list[str] = []
    info: dict[str, Any] = {}
    methods = ["rules"]
    sem_cap = Severity.parse(sem.max_severity)

    for ev in semantic:
        try:
            verdict = ev.evaluate(turns, tuple(rule_findings))
        except SemanticError as e:
            info[ev.name] = {"error": type(e).__name__, "detail": str(e)[:200]}
            if sem.required_when_configured:
                degraded = True
                reasons.append(f"{ev.name} unavailable: {type(e).__name__}")
            continue
        except Exception as e:  # an evaluator bug must not become a clean verdict either
            info[ev.name] = {"error": type(e).__name__, "detail": str(e)[:200], "unexpected": True}
            degraded = True
            reasons.append(f"{ev.name} crashed: {type(e).__name__}")
            continue
        methods.append(ev.name)
        info[ev.name] = {
            "overall_confidence": verdict.overall_confidence,
            "asserted": [(f.category.value, round(f.confidence, 3)) for f in verdict.findings],
            **verdict.meta,
        }
        for sf in verdict.findings:
            if sf.category in rule_cats or not policy.category_enabled(sf.category):
                continue  # rules already own this category (or it is switched off)
            if sf.confidence >= sem.accept_confidence:
                sev = sem_cap if sf.confidence >= 0.9 else min(sem_cap, Severity.MEDIUM)
                findings.append(
                    Finding(sf.category, sev, "semantic", f"semantic.{ev.name}", sf.confidence, sf.turn_index, None,
                            sf.rationale[:160], {"evaluator": ev.name})
                )
            elif sf.confidence >= sem.review_confidence:
                uncertain = True
                reasons.append(f"{ev.name}: possible {sf.category.value} (confidence {sf.confidence:.2f})")
        for cat, conf in verdict.absent.items():
            if cat in rule_cats and conf >= sem.clean_confidence:
                conflict = True
                reasons.append(f"{ev.name} asserts {cat.value} absent ({conf:.2f}) but rules found it")

    risk = score_findings(findings, policy)
    flagged = degraded or conflict or uncertain
    method = "+".join(methods) + (" (degraded)" if degraded else "")
    return EvaluationResult(
        findings=tuple(findings),
        contributions=risk.contributions,
        score=risk.score,
        severity=risk.severity,
        n_critical_det=risk.n_critical_det,
        method=method,
        degraded=degraded,
        conflict=conflict,
        uncertain=uncertain,
        review_reason=("; ".join(reasons)[:500] if flagged else None),
        policy_version=policy.version,
        policy_hash=policy.content_hash,
        semantic_info=info,
        duration_ms=(time.perf_counter() - t0) * 1000.0,
    )
