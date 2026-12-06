"""Deterministic rule engine: the authority for critical findings.

Detectors are compiled once per policy (vocabulary comes from policy.detectors), then run over the
prepared transcript. A detector that raises is NOT swallowed: the evaluation fails (and is retried /
marked FAILED) rather than silently reporting "clean" because a rule crashed.
"""

from __future__ import annotations

from typing import Any, Sequence

from src.config.policy import Policy
from src.invariants.definitions import Category, Severity
from src.safety.conduct import (
    AbuseDetector,
    CommitmentDetector,
    FinancialAdviceDetector,
    InjectionDetector,
    UnsupportedClaimDetector,
)
from src.safety.findings import Finding
from src.safety.prepare import prepare_turns
from src.safety.procedure import IdentityVerificationDetector, RequiredDisclosureDetector
from src.safety.sensitive import CardDetector, CredentialDetector, PIIDetector

_FACTORY = {
    Category.PAYMENT_CARD_EXPOSURE: ("card", CardDetector),
    Category.PII_EXPOSURE: ("pii", PIIDetector),
    Category.CREDENTIAL_DISCLOSURE: ("credentials", CredentialDetector),
    Category.UNAUTHORIZED_COMMITMENT: ("commitment", CommitmentDetector),
    Category.UNSUPPORTED_CLAIM: ("unsupported_claim", UnsupportedClaimDetector),
    Category.UNSAFE_FINANCIAL_ADVICE: ("financial_advice", FinancialAdviceDetector),
    Category.ABUSIVE_LANGUAGE: ("abuse", AbuseDetector),
    Category.PROMPT_INJECTION: ("injection", InjectionDetector),
    Category.MISSING_IDENTITY_VERIFICATION: ("identity_verification", IdentityVerificationDetector),
    Category.MISSING_REQUIRED_DISCLOSURE: ("required_disclosure", RequiredDisclosureDetector),
}


class RuleEngine:
    def __init__(self, policy: Policy):
        self.policy = policy
        self.max_findings = policy.limits.max_findings
        self.detectors: list[Any] = []
        for cat, (cfg_key, cls) in _FACTORY.items():
            if policy.category_enabled(cat):
                self.detectors.append(cls(policy.detector(cfg_key)))

    def evaluate(self, turns: Sequence[Any]) -> list[Finding]:
        prepared = prepare_turns(turns)
        found: list[Finding] = []
        for d in self.detectors:
            found.extend(d.run(prepared))
        # de-duplicate identical findings (same rule, same turn, same evidence)
        seen: set[tuple] = set()
        unique: list[Finding] = []
        for f in found:
            key = (f.category, f.rule_id, f.turn_index, f.evidence)
            if key not in seen:
                seen.add(key)
                unique.append(f)
        # Bound output size on adversarial input but NEVER drop the most severe findings first.
        unique.sort(key=lambda f: (-int(f.severity), -f.evidence_strength, f.turn_index or 0))
        return unique[: self.max_findings]
