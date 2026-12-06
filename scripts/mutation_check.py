"""Mutation check for the invariant checker: disable ONE checker function at a time and confirm that the matching
detection tests then FAIL. A detection test that still passes with its checker disabled would be vacuous.

usage: python -m scripts.mutation_check            (prints a table; exit 1 if any checker is not caught)
"""

from __future__ import annotations

import json
import subprocess
import sys

CHECKERS = ["_inv01", "_inv02", "_inv03", "_inv04", "_inv05", "_inv06", "_inv07_08", "_inv09", "_inv10"]
RUNNER = """
import sys, pytest
import src.invariants.checker as ck
setattr(ck, sys.argv[1], lambda *a, **k: None)
sys.exit(pytest.main(["tests/invariants/test_invariants.py", "-q", "-p", "no:cacheprovider", "-o", "addopts=", "-W", "ignore", "-k", "checker"]))
"""


def main() -> int:
    rows, bad = [], 0
    for fn in CHECKERS:
        p = subprocess.run([sys.executable, "-c", RUNNER, fn], capture_output=True, text=True)
        failed = [ln.split("::")[1].split(" ")[0] for ln in p.stdout.splitlines() if ln.startswith("FAILED")]
        caught = p.returncode != 0 and bool(failed)
        bad += 0 if caught else 1
        rows.append({"disabled": fn, "caught": caught, "failing_tests": failed})
        print(f"{fn:10s} disabled -> {'CAUGHT' if caught else 'NOT CAUGHT'} by {len(failed)} test(s): {', '.join(failed[:3])}")
    with open("benchmarks/results/mutation_check.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(rows, f, indent=1)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
