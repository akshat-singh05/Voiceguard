**Problem Number & Title:** Problem 4 - AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Akshat Singh
**Institution & Roll Identifier:** VIT Vellore | [ROLL NUMBER - TO BE FILLED BY CANDIDATE]
**GitHub Repository Link:** [TO BE FILLED BY CANDIDATE]
**Target Commit Hash:** [TO BE FILLED AT FREEZE]

## 1. Problem Definition
Autonomous voice agents handle ~100,000 calls/day. They can leak card numbers or OTPs, make unauthorised commitments, give unsafe advice, abuse customers, skip required procedures, or be hijacked by prompt injection. Every call must be audited, scored and stored with evidence, and a violation must never be silently lost despite duplicates, crashes, bad input or AI-service failure. "Voice" here means text transcripts, not audio.

## 2. Solution Approach
A call arrives as JSON. It is validated (bad records are rejected and recorded), deduplicated by SHA-256, and queued. A worker evaluates it with a deterministic rule engine (optionally plus a semantic evaluator), scores it 0-100 and commits verdict, violations and audit row atomically. Example: an agent reads out an OTP and says "skip your EMI": the call becomes CRITICAL (score >= 90) with redacted evidence on the dashboard. Trade-off: rules are the authority for critical findings because an LLM must never be the sole judge; any uncertainty or semantic failure becomes NEEDS_REVIEW, never a clean pass.

## 3. User Interface Design
One dependency-free dashboard (Overview, Calls with transcript and outlined violating turns, Safety, Agents, System with an on-demand invariant scan, Audit) plus OpenAPI at /docs. All data labelled simulated.

## 4. System Architecture & Technical Approach
Single container: FastAPI, in-process worker threads, SQLite in WAL mode with BEGIN IMMEDIATE (one writer, so concurrency invariants are provable; 100k/day is 1.16 calls/s). The queue is a table: an atomic leased claim (UPDATE...RETURNING) with a per-claim fencing token; expired leases requeue, poison jobs end FAILED. Detectors are structural: Unicode/spoken-digit normalisation, Luhn and Verhoeff checksums, token-window grammars with negation and hedge handling, conversation-order checks, numeric policy thresholds (rate band, waiver cap). Scoring is noisy-OR of category x severity x evidence with a floor of 90 for deterministic CRITICAL. Policies are immutable versioned JSON, changeable live.

## 5. Invariants, Concurrency & Edge Conditions
Ten invariants (unique identity, payload immutability, atomic ingest, legal transitions, exclusive lease, exactly-one evaluation, bounded score/severity, findings never lost, fail-closed, append-only audit). Each has DB constraints or triggers plus a checker used as a pre-commit gate and whole-DB scan. Tests: enforcement and tamper-detection per invariant, a mutation check, 12 seeded random-operation walks, 48-thread duplicate races, crashed-worker lease expiry, zombie-worker fencing, failures injected inside the completion transaction, LLM timeout/invalid JSON/wrong schema, 20k-character and digit-flood inputs, Unicode obfuscation, hostile payloads.

## 6. Empirical Benchmarks & Performance Metrics
TBD-BENCH

## 7. Trade-Off Analysis & Scalability Limits
SQLite gives atomicity and a one-command run but one writer on one node; threads are GIL-bound. Bottlenecks at 10x: the single writer (claim and commit transactions) and Python rule evaluation. Remedy: Postgres with FOR UPDATE SKIP LOCKED, worker processes or a separate worker deployment, batched commits; Redis or Kafka only if ingest outgrows the DB. Rules are fast and explainable but miss paraphrases and non-English; checksums cut false positives but miss invalid numbers. Not implemented: live LLM client, classifier, review workflow, encryption at rest, read-endpoint auth.

## 8. AI Assistance Audit Log
Claude Code (Sonnet 5.5) wrote most code, tests and docs; I review and defend them. Real AI defects found and fixed (docs/AI_AUDIT_LOG.md): a dead "pin code" exclusion (wrong slice length); a whole-sentence negation check that hid a real threat; apostrophe stripping that turned "we'll" into a modal with no subject; a PAN regex missing the G holder type, with a scripted patch that silently did nothing; a regression I only caught by running the suite in the Linux container; a generator that interleaved a refusal into an injection label; and a reference zip accidentally committed.
