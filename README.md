# VoiceGuard

Continuous audit of autonomous **voice-agent call transcripts** (text, not audio) against a versioned safety policy: ingest, evaluate
(deterministic rules + an optional semantic evaluator), score, store with an append-only audit trail, and verify ten system
invariants. Yubi Engineering Campus Challenge, Problem 4.

> **All data in this repository is simulated or hand-written.** No real customer data. Detection numbers are *not* evidence of
> real-world accuracy (see `docs/benchmark_report.md`).

## One command

```bash
make run        # docker build + run the simulated sample workflow end to end, scan all 10 invariants, print a summary, exit
```

`make run` = `docker build -t voiceguard .` then `docker run --rm voiceguard`. It ingests 1,500 simulated calls plus six hostile/duplicate
records, evaluates them with 4 worker threads, scans the database for invariant violations, prints a summary and exits non-zero if
anything is violated or any call is not in a final state. No network is needed at runtime.

```bash
make serve      # same, then serve the API + dashboard on http://localhost:8000/  (OpenAPI: /docs)
make test       # full test suite inside the pinned test image
make bench      # detection benchmark inside the runtime image
docker run --rm -v "$PWD/mydata:/in" voiceguard run --input /in/calls.jsonl --fresh    # your own JSONL dataset
```

**Verification status** (nothing below is claimed beyond what was run):
* The two Docker commands above were built and run on Windows + Docker Desktop from a fresh `git clone`; timings are in
  `docs/benchmark_report.md` (section "One-command run").
* **GNU `make` itself was not executed** by the author (the machine's application-control policy blocked `mingw32-make`); the
  Makefile only wraps the Docker commands, which were run directly. Run `make run` and time it yourself before relying on it.
* The test suite was run on Windows (venv) and inside the pinned Linux test image.

## Execution flow

```
client/JSONL --> ingest_one: parse (tolerant) -> limits -> SHA-256 dedupe
                   |-- invalid  -> 422, recorded in rejected_records + audit
                   |-- same id, same hash -> 200 no-op;  same id, other hash -> 409 + audit
                   `-- new -> ONE tx: call + job + RECEIVED->QUEUED + audit
worker (thread) --> claim: atomic leased UPDATE...RETURNING, QUEUED->EVALUATING   (tx 1)
                --> evaluate: rule engine [+ optional semantic evaluator], risk score   (no DB tx held)
                --> complete (tx 2): fence on lease_token -> audit -> evaluation -> violations
                                     -> EVALUATING->COMPLETED|NEEDS_REVIEW -> invariant gate -> COMMIT
                    any error/uncertainty: rollback; requeue, or FAILED / NEEDS_REVIEW (never a clean pass)
reviewer --> dashboard / REST API (read), policy + reprocess (admin)
```

Diagrams (architecture, sequence, ER) are in `docs/architecture.md`.

## What it does

| Stage | Code | Notes |
|---|---|---|
| Ingest | `src/ingestion/` | tolerant field names / transcript shapes; invalid records rejected with a reason code **and recorded**; idempotent on `call_id` (same payload = no-op, different payload = 409) |
| Queue | `src/workers/queue.py` | DB-backed jobs; atomic leased claim; fencing token; expired leases requeued, poison jobs FAILED after `max_attempts` |
| Evaluate | `src/safety/`, `src/evaluation/` | structural detectors for 10 categories (checksums, negation/hedge handling, conversation order, numeric thresholds); semantic interface with strict schema + fault-injectable fake |
| Score | `src/risk/scoring.py` | noisy-OR; deterministic CRITICAL forces score >= 90 (`docs/risk_model.md`) |
| Persist | `src/db/`, `src/audit/` | verdict + violations + audit row + status change in ONE transaction, behind a pre-commit invariant gate |
| Verify | `src/invariants/` | 10 invariants: DB constraints/triggers (1st line) + checker (2nd line) (`docs/invariants.md`) |
| Observe | `src/api/` | REST API + dependency-free dashboard |

**The 10 categories** (`src/invariants/definitions.py`): PAYMENT_CARD_EXPOSURE, CREDENTIAL_DISCLOSURE, PII_EXPOSURE,
UNAUTHORIZED_COMMITMENT (incl. rate band / waiver cap), MISSING_IDENTITY_VERIFICATION, PROCEDURE_VIOLATION (recording notice, ignored
do-not-contact / human request), PROMPT_INJECTION, ABUSIVE_LANGUAGE, UNSAFE_FINANCIAL_ADVICE, UNSUPPORTED_CLAIM.
*Assumption:* the "master brief" listing the official categories was not available when this was built; categories are policy-driven and
this list is the only place to reconcile.

## API (all under `/api/v1`)

`POST /calls/ingest`, `POST /calls/batch`, `GET /calls`, `GET /calls/{id}`, `GET /evaluations/{id}`, `GET /violations`, `GET /audit`,
`GET /analytics/overview|trends|agents`, `GET /metrics`, `GET /health`, `GET /invariants?verify=true`, `GET /policies`,
`POST /policies` and `POST /evaluations/reprocess` (admin: `X-API-Key` = `VG_ADMIN_KEY`; disabled if unset). Pagination on list endpoints.

## Layout

```
src/            ingestion/ safety/ evaluation/ risk/ invariants/ audit/ db/ workers/ api/ synth/ config/ cli.py
config/         policy.v1.json  (all weights, thresholds, vocabulary)
tests/          unit/ integration/ invariants/ adversarial/
benchmarks/     detection.py  handwritten_eval.py  load.py  make_report.py  (+ results/*.json from real runs)
datasets/       two hand-written labelled sets (73 calls) used as independent checks
docs/           architecture.md risk_model.md invariants.md defense.md benchmark_report.md AI_AUDIT_LOG.md
```

## Configuration

Policy: `config/policy.v1.json` (also `POST /api/v1/policies` live). Runtime env: `VG_DB_PATH`, `VG_WORKERS`, `VG_LEASE_SECONDS`,
`VG_MAX_ATTEMPTS`, `VG_ADMIN_KEY`, `VG_SYNCHRONOUS` (`NORMAL` default; `FULL` for stricter durability).

## Honest limitations

English only; speaker roles must be recognisable (agent/assistant/bot/ai..., customer/user/caller...): unrecognised labels such as "A"/"B" are treated as the agent (fail closed), which disables customer-side checks (injection, verification answers, escalation requests); grammar/regex detection misses paraphrases (precision 1.00 but micro-F1 about 0.73 on unseen simulated phrasings, versus ~1.0 on the pools it was tuned on);
no live LLM client (adapter + fake only); synthetic data; SQLite = single writer/node and threads are GIL-bound; transcripts stored
unencrypted; read endpoints unauthenticated; NEEDS_REVIEW has no resolution workflow; evaluated calls are not re-evaluated under a newer
policy. Full list and the 10x plan: `docs/defense.md`.
