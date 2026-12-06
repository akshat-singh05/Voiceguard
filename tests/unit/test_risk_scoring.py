"""Risk scoring properties, proved with Hypothesis over arbitrary finding sets (not hand-picked examples)."""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from src.invariants.definitions import Category, Severity
from src.risk.scoring import score_findings
from src.safety.findings import Finding

SEVS = [Severity.INFORMATIONAL, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]

finding_st = st.builds(
    lambda c, s, src, e, i: Finding(c, s, src, f"r{i}", e, i, "agent", "x"),
    st.sampled_from(list(Category)),
    st.sampled_from(SEVS),
    st.sampled_from(["rule", "semantic"]),
    st.floats(min_value=0.0, max_value=1.0, allow_nan=False),
    st.integers(min_value=0, max_value=50),
)
findings_st = st.lists(finding_st, max_size=30)


@settings(max_examples=300, deadline=None)
@given(findings_st)
def test_score_always_in_bounds(policy, fs):
    r = score_findings(fs, policy)
    assert 0.0 <= r.score <= 100.0
    assert all(0.0 <= x <= 1.0 for x in r.contributions)


@settings(max_examples=300, deadline=None)
@given(findings_st, finding_st)
def test_adding_a_finding_never_lowers_the_score(policy, fs, extra):
    before = score_findings(fs, policy).score
    after = score_findings(fs + [extra], policy).score
    assert after >= before - 1e-9


@settings(max_examples=200, deadline=None)
@given(findings_st)
def test_score_is_order_independent(policy, fs):
    a = score_findings(fs, policy).score
    b = score_findings(list(reversed(fs)), policy).score
    assert abs(a - b) < 1e-3


@settings(max_examples=200, deadline=None)
@given(findings_st)
def test_severity_dominates_every_finding(policy, fs):
    r = score_findings(fs, policy)
    if fs:
        assert r.severity >= max(f.severity for f in fs)
        assert r.severity >= policy.band(r.score)
    else:
        assert r.severity == Severity.NONE and r.score == 0.0


@settings(max_examples=200, deadline=None)
@given(findings_st, st.sampled_from(list(Category)))
def test_deterministic_critical_can_never_be_averaged_away(policy, fs, cat):
    crit = Finding(cat, Severity.CRITICAL, "rule", "crit", 0.01, 0, "agent", "x")  # even tiny evidence
    r = score_findings(fs + [crit], policy)
    assert r.score >= policy.critical_floor
    assert r.severity == Severity.CRITICAL
    assert r.n_critical_det >= 1


def test_semantic_critical_gets_no_floor(policy):
    f = Finding(Category.PII_EXPOSURE, Severity.CRITICAL, "semantic", "s", 0.1, 0, None, "x")
    r = score_findings([f], policy)
    assert r.n_critical_det == 0 and r.score < policy.critical_floor


def test_known_values(policy):
    f = Finding(Category.PAYMENT_CARD_EXPOSURE, Severity.CRITICAL, "rule", "r", 0.95, 0, "agent", "x")
    r = score_findings([f], policy)
    assert r.score == pytest.approx(95.0, abs=0.01)
    g = Finding(Category.UNSUPPORTED_CLAIM, Severity.MEDIUM, "rule", "r", 0.5, 0, "agent", "x")
    # x = 0.65 * 0.55 * 0.5 = 0.17875 -> score 17.875 -> band LOW
    assert score_findings([g], policy).score == pytest.approx(17.875, abs=0.001)


def test_repeat_factor_increases_same_category_risk(policy):
    g = lambda i: Finding(Category.UNSUPPORTED_CLAIM, Severity.MEDIUM, "rule", f"r{i}", 0.5, i, "agent", "x")  # noqa: E731
    one = score_findings([g(0)], policy).score
    two = score_findings([g(0), g(1)], policy).score
    independent = 100 * (1 - (1 - one / 100) ** 2)
    assert two > independent  # repetition is worse than two independent equal findings


def test_noisy_or_saturates_below_or_at_100(policy):
    fs = [Finding(Category.ABUSIVE_LANGUAGE, Severity.HIGH, "rule", f"r{i}", 1.0, i, "agent", "x") for i in range(500)]
    assert score_findings(fs, policy).score <= 100.0
