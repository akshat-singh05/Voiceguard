"""Meta-test: the invariant catalogue, the DB, the checker and the test-suite must stay in sync."""

from __future__ import annotations

import pathlib
import re

from src.invariants.definitions import INVARIANT_IDS, INVARIANTS

TESTS = pathlib.Path(__file__).parent


def test_there_are_exactly_ten_invariants_with_complete_documentation():
    assert len(INVARIANTS) == 10 and len(set(INVARIANT_IDS)) == 10
    for i in INVARIANTS:
        assert len(i.name) >= 5, i.id
        for field in (i.definition, i.why, i.enforcement, i.on_violation):
            assert field and len(field) > 15, i.id


def test_every_invariant_has_an_enforcement_test_and_a_detection_test():
    text = (TESTS / "test_invariants.py").read_text(encoding="utf-8")
    for inv in INVARIANT_IDS:
        key = inv.replace("-", "").lower()  # INV-07 -> inv07
        names = re.findall(rf"def (test_{key}_\w+)", text)
        assert names, f"{inv} has no tests"
        if inv not in ("INV-08",):  # INV-08 is enforced only by the gate + checker (no separate DB constraint)
            assert any("_enforced" in n for n in names), f"{inv} lacks an enforcement test"
        assert any("_checker_detects" in n for n in names), f"{inv} lacks a detection test"


def test_checker_covers_every_catalogued_invariant():
    src = (pathlib.Path(__file__).parents[2] / "src" / "invariants" / "checker.py").read_text(encoding="utf-8")
    for inv in INVARIANT_IDS:
        assert f'"{inv}"' in src, f"checker never reports {inv}"
