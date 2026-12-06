# Architecture

"Voice" here means **text transcripts** of calls, not audio. All shipped data is simulated.

## Components

```mermaid
flowchart LR
  subgraph Container["one container (python:3.12.10-slim-bookworm)"]
    API["FastAPI<br/>ingest / query / analytics / admin / dashboard"]
    subgraph Pool["in-process worker pool (threads)"]
      W1["worker"] --- W2["worker"] --- W3["worker ..."]
    end
    DB[("SQLite (WAL)<br/>calls, jobs(queue), evaluations,<br/>violations, audit_log, policies,<br/>rejected_records")]
    RE["rule engine (authority)"]
    SEM["semantic evaluator interface<br/>(LLM adapter + fault-injectable fake)"]
  end
  Client["voice-agent platform / JSONL dataset"] -->|"POST /calls/ingest, /batch, or CLI run"| API
  API -->|"validate, dedupe, call+job in ONE tx"| DB
  Pool -->|"claim (atomic, leased)"| DB
  Pool --> RE
  Pool -.-> SEM
  Pool -->|"complete: eval+violations+audit+status in ONE tx, invariant gate"| DB
  API -->|reads| DB
```

* **Why one container / SQLite:** an evaluator runs `docker build && docker run`; a multi-container stack risks the
  3-minute and init-failure rules. SQLite's single writer makes the concurrency invariants provable. 100,000 calls/day is
  1.16 calls/s on average. Measured capacity is in `docs/benchmark_report.md`.
* **Queue = a table.** `jobs` has one row per call (UNIQUE call_pk). A worker claims with a single
  `UPDATE ... WHERE id=(SELECT ... PENDING ...) RETURNING` inside `BEGIN IMMEDIATE`, stamping `lease_owner`, `lease_token`
  (a fresh UUID: the fencing token) and `lease_expires_at`. Expired leases are requeued (or FAILED after `max_attempts`).
* **No transaction is held during evaluation**, so a slow semantic call never blocks the single writer.

## Ingest to completion

```mermaid
sequenceDiagram
  participant C as Client
  participant A as API (ingest_one)
  participant D as SQLite
  participant W as Worker
  C->>A: POST /calls/ingest (any accepted JSON shape)
  A->>A: parse (tolerant), size/turn limits, SHA-256(canonical payload)
  alt invalid
    A->>D: tx: audit INGEST_REJECTED + rejected_records
    A-->>C: 422 + reason code
  else valid
    A->>D: BEGIN IMMEDIATE; INSERT call ON CONFLICT DO NOTHING
    alt inserted
      A->>D: audit RECEIVED; INSERT job; guarded UPDATE RECEIVED->QUEUED; audit; COMMIT
      A-->>C: 201
    else same id, same hash
      A-->>C: 200 duplicate (no-op, nothing written)
    else same id, different hash
      A->>D: audit CONFLICT_REJECTED; COMMIT
      A-->>C: 409
    end
  end
  W->>D: tx1: claim job (lease+token), QUEUED->EVALUATING, audit
  W->>W: evaluate (rules [+ semantic]); no DB tx held
  W->>D: tx2: fence on lease_token -> audit EVALUATION_COMMITTED -> evaluation -> violations -> EVALUATING->COMPLETED|NEEDS_REVIEW -> verify_call() gate -> COMMIT
  Note over W,D: gate failure or any error => ROLLBACK everything; call FAILED/requeued, never half-written, never a clean COMPLETED
```

## State machine

`None -> RECEIVED -> QUEUED -> EVALUATING -> COMPLETED | NEEDS_REVIEW | FAILED`; `EVALUATING -> QUEUED` (lease expiry or retryable
error); `FAILED -> QUEUED` (admin reprocess only). `REJECTED` is recorded in `rejected_records` + audit (invalid input has no
trustworthy `call_id`, so it never gets a `calls` row). Only these edges are legal (`LEGAL_TRANSITIONS`, exhaustively tested).
Evaluated calls are **never** re-run in place, which keeps "exactly one evaluation per call" (INV-06) true.

## Data model

```mermaid
erDiagram
  calls ||--|| jobs : "1:1 (UNIQUE call_pk)"
  calls ||--o| evaluations : "0..1 (UNIQUE call_pk)"
  evaluations ||--o{ violations : has
  audit_log ||--o| evaluations : "audit_id (NOT NULL)"
  audit_log ||--o{ violations : "audit_id (NOT NULL)"
  calls ||--o{ audit_log : "call_pk"
  policies ||--o{ evaluations : "policy_version"
  calls { int id PK  text call_id UK  text agent_id  text payload_json  text payload_hash  text status }
  jobs { int id PK  int call_pk UK  text status  int attempts  text lease_owner  text lease_token  real lease_expires_at  text last_error }
  evaluations { int id PK  int call_pk UK  int audit_id  text policy_version  real score  text severity  int degraded  int conflict  int uncertain  text review_reason }
  violations { int id PK  int evaluation_id  int audit_id  text category  text severity  text source  text rule_id  real evidence_strength  text evidence }
  audit_log { int seq PK  text event_type  int call_pk  text status_from  text status_to  text actor  text error }
```

`audit_log`, `evaluations`, `violations` and the immutable columns of `calls` have BEFORE UPDATE/DELETE triggers.

## Detection (`src/safety/`)

Detectors are structural, driven by the policy (vocabulary in `config/`, not in code): Unicode/zero-width/lookalike/digit
normalisation and spoken-digit folding; Luhn (cards) and Verhoeff (Aadhaar) checksums; token-window grammars with negation
and hedge handling (so "never share your OTP", "I cannot waive the fee", "returns are not guaranteed" are not flagged);
conversation-order checks (account details before verification; ignored do-not-contact / human requests; whether the agent
*complied* with an injection); numeric business thresholds (rate band, waiver cap). No regex is built from policy data,
so a policy edit cannot introduce a ReDoS. Evidence is stored **redacted** (digit runs masked), never raw PAN/OTP.

## Where to change things

| Need | Change |
|---|---|
| thresholds / weights / floor / bands | `config/policy.v1.json` (or `POST /api/v1/policies`) |
| rate band, waiver cap | `detectors.commitment.allowed_rate_range`, `max_waiver_pct` |
| required disclosures | `detectors.required_disclosure.requirements` (`enabled`, `any_of`, `near`) |
| worker count / lease / attempts | `VG_WORKERS`, `VG_LEASE_SECONDS`, `VG_MAX_ATTEMPTS` |
| new violation *category* | enum in `src/invariants/definitions.py` + policy `categories` + a detector in `src/safety/` + `_FACTORY` in `rule_engine.py` |
| real LLM | implement `LLMClient.complete` (`src/evaluation/llm_evaluator.py`) and pass `LLMEvaluator(client)` as a semantic evaluator |
