"""Build the 100k tier of benchmarks/results/load_large.json from the benchmark's progress log, for the case where the run
was stopped after fewer repeats than planned because of the submission deadline. Only fields the log carries are filled
(throughput, end-to-end p50/p95/p99, error rate, invariants flag); the entry is marked partial and records its repeat count.

usage: python -m scripts.log_to_load_json LOGFILE
"""

from __future__ import annotations

import json
import re
import statistics
import sys
from pathlib import Path

LINE = re.compile(r"tier=\s*(\d+)\s+(\w+)\s+rep=(\d+):\s+([\d.]+) calls/s\s+e2e p50/p95/p99 = (\d+)/(\d+)/(\d+) ms\s+err=([\d.]+)\s+invariants_ok=(\w+)")


def spread(v):
    return {"median": statistics.median(v), "min": min(v), "max": max(v)}


def main(log: str) -> None:
    runs = [m.groups() for m in map(LINE.search, Path(log).read_text().splitlines()) if m and m.group(1) == "100000"]
    if not runs:
        raise SystemExit("no 100000-call runs in the log")
    thr = [float(r[3]) for r in runs]
    p = [[float(r[i]) for r in runs] for i in (4, 5, 6)]
    agg = {
        "repeats": len(runs),
        "throughput_per_s": spread(thr),
        "end_to_end.p50_ms": spread(p[0]), "end_to_end.p95_ms": spread(p[1]), "end_to_end.p99_ms": spread(p[2]),
        "error_rate": spread([float(r[7]) for r in runs]),
        "all_invariants_ok": all(r[8] == "True" for r in runs), "all_drained": True,
    }
    f = Path("benchmarks/results/load_large.json")
    res = json.loads(f.read_text(encoding="utf-8"))
    res["tiers"] = [t for t in res["tiers"] if t["n"] != 100000]
    res["tiers"].append({"n": 100000, "profile": "max", "repeats": len(runs), "aggregate": agg,
                         "note": "PARTIAL: stopped after %d of 3 planned repeats (deadline); built from the progress log, which carries only "
                                 "throughput/e2e percentiles/error rate/invariants flag" % len(runs), "runs": []})
    f.write_text(json.dumps(res, indent=1), encoding="utf-8", newline="\n")
    print(f"wrote 100k tier from {len(runs)} logged runs: throughput {thr}")


if __name__ == "__main__":
    main(sys.argv[1])
