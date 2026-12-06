from __future__ import annotations

import copy
import json

import pytest
from pydantic import ValidationError

from src.config import load_policy, policy_from_dict
from src.config.store import PolicyConflict, PolicyStore
from src.invariants.definitions import Severity


def raw(policy):
    return json.loads(policy.canonical_json())


def test_policy_loads_and_hash_is_stable(policy):
    assert policy.version == "v1"
    assert load_policy().content_hash == policy.content_hash
    assert len(policy.content_hash) == 64


def test_band_mapping(policy):
    assert policy.band(0) == Severity.NONE
    assert policy.band(0.5) == Severity.INFORMATIONAL
    assert policy.band(20) == Severity.LOW
    assert policy.band(50) == Severity.MEDIUM
    assert policy.band(70) == Severity.HIGH
    assert policy.band(95) == Severity.CRITICAL


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["categories"].pop("PII_EXPOSURE"),
        lambda d: d["categories"].update({"BRAND_NEW": {"weight": 0.5}}),
        lambda d: d["categories"]["PII_EXPOSURE"].update({"weight": 0}),
        lambda d: d["categories"]["PII_EXPOSURE"].update({"weight": 1.5}),
        lambda d: d.update({"critical_floor": 10}),  # floor below CRITICAL band
        lambda d: d["severity_bands"].update({"HIGH": 99, "CRITICAL": 85}),  # not increasing
        lambda d: d["severity_weights"].update({"LOW": 0.9}),  # decreasing with severity
        lambda d: d["semantic"].update({"review_confidence": 0.99}),  # review > accept
        lambda d: d["semantic"].update({"max_severity": "CRITICAL"}),  # semantic may never be critical
        lambda d: d.update({"unknown_field": 1}),
        lambda d: d.update({"repeat_factor": 3}),
    ],
)
def test_invalid_policies_rejected(policy, mutate):
    d = copy.deepcopy(raw(policy))
    mutate(d)
    with pytest.raises(ValidationError):
        policy_from_dict(d)


def test_store_seeds_and_serves_active(db, policy):
    s = PolicyStore(db, policy)
    assert s.get_active().version == "v1" and s.get("v1").content_hash == policy.content_hash
    assert s.get("nope") is None


def test_policy_versions_are_immutable(db, policy):
    s = PolicyStore(db, policy)
    d = raw(policy)
    d["critical_floor"] = 95.0
    with pytest.raises(PolicyConflict):
        s.activate(policy_from_dict(d))  # same version string, different content


def test_activating_new_version_changes_behaviour_live(db, policy):
    s = PolicyStore(db, policy, ttl=0.0)
    d = raw(policy)
    d["version"] = "v2"
    d["categories"]["UNSUPPORTED_CLAIM"]["enabled"] = False
    s.activate(policy_from_dict(d))
    assert s.get_active().version == "v2"
    assert not s.get_active().category_enabled("UNSUPPORTED_CLAIM")
    assert s.get("v1") is not None  # old version stays resolvable for old evaluations
    assert [v["active"] for v in s.list_versions()].count(1) == 1


def test_disabling_category_removes_its_detector(db, policy):
    from src.evaluation.rule_engine import RuleEngine
    from src.ingestion.models import Turn

    d = raw(policy)
    d["version"] = "v-nocard"
    d["categories"]["PAYMENT_CARD_EXPOSURE"]["enabled"] = False
    eng = RuleEngine(policy_from_dict(d))
    out = eng.evaluate([Turn(index=0, speaker="agent", text="Your card number is 4111 1111 1111 1111.")])
    assert not [f for f in out if f.category.value == "PAYMENT_CARD_EXPOSURE"]
