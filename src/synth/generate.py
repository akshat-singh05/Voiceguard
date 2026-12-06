"""CLI: write a SIMULATED dataset as JSONL (calls) plus a parallel labels file.

    python -m src.synth.generate --n 1500 --seed 7 --pool A --out data/sample.jsonl
Writes data/sample.jsonl (ingestible, no labels inside) and data/sample.labels.jsonl ({"call_id","labels"}).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.synth.generator import generate_many


def write_dataset(path: str | Path, n: int, seed: int, pool: str, prefix: str = "sim") -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    labels_path = path.with_suffix(".labels.jsonl")
    with path.open("w", encoding="utf-8", newline="\n") as f, labels_path.open("w", encoding="utf-8", newline="\n") as lf:
        for rec, labels in generate_many(n, seed=seed, pool=pool, prefix=prefix):
            f.write(json.dumps(rec) + "\n")
            lf.write(json.dumps({"call_id": rec["call_id"], "labels": sorted(labels)}) + "\n")
    return path


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--n", type=int, default=1500)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--pool", choices=["A", "B", "C", "D"], default="A")
    ap.add_argument("--prefix", default="sim")
    ap.add_argument("--out", default="data/sample.jsonl")
    a = ap.parse_args()
    p = write_dataset(a.out, a.n, a.seed, a.pool, a.prefix)
    print(f"wrote {a.n} SIMULATED calls to {p} (+ labels file); every record has metadata.simulated=true")


if __name__ == "__main__":
    main()
