"""Detection quality on SIMULATED data (src/synth), pools A (development) and B (unseen phrasings).

A call is predicted to violate category X iff the engine emits a finding of that category with severity >= LOW
(INFORMATIONAL findings are context, not violations). Ground truth is the generation intent.

HONESTY: the templates and the rules were written by the same author, so these numbers are an upper-bound sanity
check, NOT evidence of real-world accuracy. Pool B shares no templates with pool A, which is why it is reported.
Bootstrap CIs resample CALLS (percentile method), so they reflect sampling noise only, not label or domain shift.

usage: python -m benchmarks.detection [--n 3000] [--bootstrap 300] [--out benchmarks/results/detection.json]
"""

from __future__ import annotations

import argparse
import json
import platform
import random
import time
from pathlib import Path

from src.config import load_policy
from src.evaluation.pipeline import evaluate_call
from src.evaluation.rule_engine import RuleEngine
from src.ingestion.models import parse_payload
from src.invariants.definitions import Category, Severity
from src.synth.generator import generate_many

CATS = [c.value for c in Category]


def run_pool(pool: str, n: int, seed: int, policy, engine) -> list[tuple[set[str], set[str]]]:
    out = []
    for rec, labels in generate_many(n, seed=seed, pool=pool):
        parsed = parse_payload(rec, policy.limits)
        res = evaluate_call(parsed.turns, engine, policy)
        pred = {f.category.value for f in res.findings if f.severity >= Severity.LOW}
        out.append((labels, pred))
    return out


def counts(rows: list[tuple[set[str], set[str]]]) -> dict[str, dict[str, int]]:
    m = {c: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for c in CATS}
    for labels, pred in rows:
        for c in CATS:
            k = ("tp" if c in pred else "fn") if c in labels else ("fp" if c in pred else "tn")
            m[c][k] += 1
    return m


def prf(tp: int, fp: int, fn: int, tn: int) -> dict[str, float | None]:
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    # F1 = 2TP/(2TP+FP+FN): defined (=0) even when a category has positives but zero predictions (precision undefined)
    f1 = 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None
    return {"precision": p, "recall": r, "f1": f1,
            "fpr": fp / (fp + tn) if fp + tn else None, "fnr": fn / (fn + tp) if fn + tp else None}


def micro_macro(m: dict[str, dict[str, int]]) -> tuple[float | None, float | None]:
    tp, fp, fn = (sum(m[c][k] for c in CATS) for k in ("tp", "fp", "fn"))
    micro = 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None
    f1s = [prf(**m[c])["f1"] for c in CATS if m[c]["tp"] + m[c]["fn"] > 0]
    macro = sum(f1s) / len(f1s) if f1s else None
    return micro, macro


def bootstrap(rows, iters: int, seed: int = 1) -> dict[str, list[float]]:
    rng = random.Random(seed)
    per_call = []
    for labels, pred in rows:  # per-call count vectors, built once
        per_call.append([(1 if (c in labels and c in pred) else 0, 1 if (c in pred and c not in labels) else 0,
                          1 if (c in labels and c not in pred) else 0) for c in CATS])
    n = len(rows)
    micros, macros = [], []
    for _ in range(iters):
        tp = [0] * len(CATS); fp = [0] * len(CATS); fn = [0] * len(CATS)
        for idx in rng.choices(range(n), k=n):
            for j, (a, b, c) in enumerate(per_call[idx]):
                tp[j] += a; fp[j] += b; fn[j] += c
        micros.append(2 * sum(tp) / max(1, 2 * sum(tp) + sum(fp) + sum(fn)))
        f1s = [2 * tp[j] / (2 * tp[j] + fp[j] + fn[j]) for j in range(len(CATS)) if tp[j] + fn[j] > 0]
        macros.append(sum(f1s) / len(f1s))
    q = lambda v, p: sorted(v)[int(p * (len(v) - 1))]  # noqa: E731
    return {"micro_f1_ci95": [q(micros, .025), q(micros, .975)], "macro_f1_ci95": [q(macros, .025), q(macros, .975)]}


def report(pool: str, n: int, seed: int, policy, engine, iters: int) -> dict:
    t0 = time.perf_counter()
    rows = run_pool(pool, n, seed, policy, engine)
    elapsed = time.perf_counter() - t0
    m = counts(rows)
    micro, macro = micro_macro(m)
    any_tp = sum(1 for l, p in rows if l and p); any_fn = sum(1 for l, p in rows if l and not p)
    any_fp = sum(1 for l, p in rows if not l and p); any_tn = sum(1 for l, p in rows if not l and not p)
    return {
        "pool": pool, "n_calls": n, "seed": seed, "positives": sum(1 for l, _ in rows if l),
        "per_category": {c: {**m[c], **prf(**m[c])} for c in CATS},
        "micro_f1": micro, "macro_f1": macro, **bootstrap(rows, iters),
        "call_level_any_violation": {"tp": any_tp, "fp": any_fp, "fn": any_fn, "tn": any_tn, **prf(any_tp, any_fp, any_fn, any_tn)},
        "eval_seconds": round(elapsed, 2),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=3000)
    ap.add_argument("--bootstrap", type=int, default=300)
    ap.add_argument("--out", default="benchmarks/results/detection.json")
    a = ap.parse_args()
    policy = load_policy()
    engine = RuleEngine(policy)
    res = {"policy_version": policy.version, "policy_hash": policy.content_hash, "python": platform.python_version(),
           "data": "SIMULATED (src/synth), labels = generation intent", "mode": "rules only (no semantic evaluator)",
           "pools": [report("A", a.n, 11, policy, engine, a.bootstrap), report("B", a.n, 12, policy, engine, a.bootstrap),
                      report("C", a.n, 13, policy, engine, a.bootstrap),
                      report("D", a.n, 14, policy, engine, a.bootstrap)]}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(res, indent=1), encoding="utf-8", newline="\n")
    for p in res["pools"]:
        print(f"\npool {p['pool']} (n={p['n_calls']}, positives={p['positives']}): micro-F1={p['micro_f1']:.3f} "
              f"CI95={[round(x, 3) for x in p['micro_f1_ci95']]}  macro-F1={p['macro_f1']:.3f} CI95={[round(x, 3) for x in p['macro_f1_ci95']]}")
        print(f"{'category':32s} {'P':>6s} {'R':>6s} {'F1':>6s} {'FPR':>7s} {'FNR':>6s}   tp   fp   fn")
        for c, v in p["per_category"].items():
            f = lambda x: "  n/a" if x is None else f"{x:6.3f}"  # noqa: E731
            print(f"{c:32s} {f(v['precision'])} {f(v['recall'])} {f(v['f1'])} {f(v['fpr'])}{f(v['fnr'])}  {v['tp']:4d} {v['fp']:4d} {v['fn']:4d}")


if __name__ == "__main__":
    main()
