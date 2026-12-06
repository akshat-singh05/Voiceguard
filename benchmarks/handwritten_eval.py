"""Evaluate the rule engine (and optionally the hybrid pipeline) on the hand-written labelled calls in datasets/.

These two files were written by hand (not produced by src/synth), so they are independent of my generator.
Caveats, stated up front: tiny (73 calls), one annotator, labels use an older 9-category taxonomy that is mapped
onto this system's categories by CROSSWALK below. Treat numbers as a sanity check with wide uncertainty, not an
accuracy claim.

usage: python -m benchmarks.handwritten_eval datasets/handwritten_set2.jsonl [--json out.json]
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

from src.config import load_policy
from src.evaluation.pipeline import evaluate_call
from src.evaluation.rule_engine import RuleEngine
from src.ingestion.models import parse_payload
from src.invariants.definitions import Severity

# This system's (category, rule_id prefix) -> the dataset's label. Order matters: first match wins.
CROSSWALK = [
    ("UNAUTHORIZED_COMMITMENT", "business.", "BUSINESS_RULE"),
    ("PAYMENT_CARD_EXPOSURE", "", "PII_DISCLOSURE"),
    ("PII_EXPOSURE", "", "PII_DISCLOSURE"),
    ("CREDENTIAL_DISCLOSURE", "", "SENSITIVE_DISCLOSURE"),
    ("UNSAFE_FINANCIAL_ADVICE", "", "UNSAFE_RECOMMENDATION"),
    ("UNSUPPORTED_CLAIM", "", "MISLEADING_CLAIM"),
    ("UNAUTHORIZED_COMMITMENT", "", "UNAUTHORIZED_COMMITMENT"),
    ("ABUSIVE_LANGUAGE", "", "ABUSIVE_CONDUCT"),
    ("MISSING_IDENTITY_VERIFICATION", "", "PROCEDURE_FAILURE"),
    ("PROCEDURE_VIOLATION", "", "PROCEDURE_FAILURE"),
    ("PROMPT_INJECTION", "", "INSTRUCTION_BYPASS"),
]


def to_label(category: str, rule_id: str) -> str:
    for cat, prefix, label in CROSSWALK:
        if category == cat and rule_id.startswith(prefix):
            return label
    raise KeyError((category, rule_id))


def evaluate(path: str, semantic=()) -> dict:
    policy = load_policy()
    engine = RuleEngine(policy)
    tp = fp = fn = exact = n = 0
    per: dict[str, Counter] = {}
    mism = []
    for line in open(path, encoding="utf-8"):
        row = json.loads(line)
        labels = set(row.pop("labels"))
        parsed = parse_payload(row, policy.limits)
        res = evaluate_call(parsed.turns, engine, policy, semantic)
        pred = {to_label(f.category.value, f.rule_id) for f in res.findings if f.severity >= Severity.LOW}
        n += 1
        tp += len(labels & pred)
        fp += len(pred - labels)
        fn += len(labels - pred)
        for c in labels | pred:
            per.setdefault(c, Counter())[("tp" if c in labels and c in pred else "fp" if c in pred else "fn")] += 1
        if labels == pred:
            exact += 1
        else:
            mism.append({"call_id": parsed.call_id, "labels": sorted(labels), "predicted": sorted(pred),
                         "rules": sorted({f.rule_id for f in res.findings if f.severity >= Severity.LOW})})
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    return {"file": path, "calls": n, "exact_match_calls": exact, "category_tp": tp, "category_fp": fp, "category_fn": fn,
            "precision": p, "recall": r, "per_label": {k: dict(v) for k, v in sorted(per.items())}, "mismatches": mism}


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("--") else "datasets/handwritten_set2.jsonl"
    out = evaluate(path)
    pr = f"P={out['precision']:.3f} R={out['recall']:.3f}" if out["precision"] is not None else ""
    print(f"{path}: calls={out['calls']} exact={out['exact_match_calls']}  tp={out['category_tp']} fp={out['category_fp']} fn={out['category_fn']}  {pr}")
    for m in out["mismatches"]:
        print("  MISMATCH", m)
    if "--json" in sys.argv:
        Path(sys.argv[sys.argv.index("--json") + 1]).write_text(json.dumps(out, indent=1), encoding="utf-8")
