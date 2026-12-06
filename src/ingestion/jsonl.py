"""JSONL entrypoint for unseen datasets: one JSON object per line; bad lines are recorded, not fatal."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Iterator

from src.config.policy import Policy
from src.db.engine import Database
from src.ingestion.service import IngestResult, ingest_one


def iter_lines(path: str | Path) -> Iterator[bytes]:
    with open(path, "rb") as fh:
        for line in fh:
            line = line.strip()
            if line:
                yield line


def ingest_jsonl(
    db: Database, path: str | Path, *, policy: Policy, max_attempts: int = 3
) -> tuple[Counter, list[IngestResult]]:
    results: list[IngestResult] = []
    counts: Counter = Counter()
    for raw in iter_lines(path):
        r = ingest_one(db, raw, policy=policy, max_attempts=max_attempts, actor="jsonl")
        counts[r.outcome] += 1
        if r.outcome in ("REJECTED", "CONFLICT"):
            results.append(r)  # keep only the interesting ones; counts cover the rest
    return counts, results
