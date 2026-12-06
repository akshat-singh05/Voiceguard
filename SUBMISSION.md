**Submission Header:** Problem 4 - AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Akshat Singh
**Institution & Roll Identifier:** VIT Vellore | 23BKT0005
**GitHub Repository Link:** https://github.com/akshat-singh05/Voiceguard
**Target Commit Hash:** d66416765f3b0cf0721699dd7a3bfaf94ec8bbb3 (code freeze; the next commit only records this hash)

## 1. Problem Definition
Autonomous voice agents handle ~100,000 calls/day (1.16/s average). They can leak card numbers or OTPs, make unauthorised commitments, give unsafe advice, abuse customers, skip required procedures, or be hijacked by prompt injection. Every call must be audited, scored and evidenced, and no violation may be silently lost despite duplicates, crashes, bad input or AI-service failure. "Voice" means text transcripts, not audio.

## 2. Solution Approach with Usecase
1. The platform POSTs a transcript (any common JSON shape) or loads a JSONL file.
2. Invalid records get 422 and are recorded; identical resubmissions are no-ops; a changed resubmission gets 409 plus an audit row.
3. A worker leases the call and runs deterministic detectors for 10 categories under the active, versioned policy.
4. It scores 0-100 and commits verdict, violations and audit row in one transaction behind an invariant gate.
5. A reviewer sees flagged calls, outlined violating turns with redacted evidence, and the audit trail; policy changes apply live.

Usecase: an agent reads out an OTP and says "skip your EMI": CRITICAL, score >= 90.
Trade-off: rules are authoritative for critical findings (an LLM is never sole judge); uncertainty or semantic failure becomes NEEDS_REVIEW, never a clean pass, costing reviewer time.

## 3. User Interface Design
One dependency-free dashboard (Overview, Calls with transcript, Safety, Agents, System, Audit) plus OpenAPI at /docs. All data labelled simulated.

## 4. System Architecture & Technical Approach
Formulation: x_i = w_cat * w_sev * evidence_i * (1 + rho*(n_same_category - 1)); score = 100 * (1 - prod(1 - x_i)) (noisy-OR: bounded, saturating, monotone); a deterministic CRITICAL forces score >= 90; severity = max(band(score), worst finding).
Runtime: one container, FastAPI, worker threads, SQLite WAL with BEGIN IMMEDIATE (single writer makes concurrency invariants provable). The queue is a table: atomic leased claim (UPDATE...RETURNING) with a per-claim fencing token; expired leases requeue; poison jobs end FAILED. Detectors: Unicode/spoken-digit normalisation, Luhn and Verhoeff checksums, linear token-window grammars with negation handling (no regex built from policy, so no ReDoS), conversation-order checks, numeric thresholds. Policies are immutable versioned JSON.

## 5. Invariants, Concurrency & Edge Conditions
Ten invariants: unique identity, payload immutability, atomic ingest, legal transitions, exclusive lease, exactly-one evaluation, bounded score, findings never lost, fail-closed, append-only audit. Each has DB constraints/triggers plus a checker (pre-commit gate and whole-DB scan). Tests: enforcement and tamper-detection per invariant, mutation check, seeded random-operation walks, 48-thread duplicate races, lease expiry, zombie-worker fencing, faults injected inside the commit transaction, LLM timeout/invalid JSON/wrong schema, digit-flood and Unicode-obfuscation inputs.

## 6. Empirical Benchmarks & Performance Metrics
Environment: Intel x64, 8 logical CPUs, 7.8 GB, Windows, Python 3.12.10, SQLite 3.49.1, 4 worker threads, rules-only, simulated calls, temp-dir DB.
Throughput, calls/s median (min-max) of 3: 1k 61 (57-70); 10k 60 (56-63); 50k 47 (47-47); 100k 29 (28-31) [only 2 runs: deadline]; 0 errors, invariants held every run. Unsaturated e2e p50/p95/p99: 47/141/206 ms. Saturated e2e p50 686 s at 100k (queue wait).
Detection (positive = severity >= LOW; labels = generation intent): precision >= 0.99; micro-F1 ~1.00 on tuned pools; unseen: pool C first run 0.74 (95% CI 0.72-0.75), fresh pool D 0.73 (95% CI 0.71-0.75). 73 hand-written calls: set 1 38/38 exact (tuned); set 2 first look 4/35, 27/35 after one informed fix (P 0.94, R 0.68). Synthetic, not real-world, accuracy.

## 7. Trade-Off Analysis & Scalability Limits
SQLite gives atomicity and a one-command run but one writer, one node; threads are GIL-bound. Capacity falls as the DB grows (61 calls/s at 1k, 29 at 100k) yet is ~25x the 1.16/s average; 10x (11.6/s) fits; the limit is ~3M calls/day. Workers->calls/s: 1->74, 2->61, 4->63, 8->55. Bottlenecks: three write transactions per call through one writer (ingest, claim, complete+gate) and pure-Python rule evaluation. Remedy: Postgres with FOR UPDATE SKIP LOCKED, worker processes, batched commits; Redis/Kafka only if ingest outgrows the DB. Rules are explainable but miss paraphrases. Not implemented: live LLM client, classifier, review workflow, encryption, read auth.

## 8. AI Assistance Audit Log
Claude Code (Sonnet 5.5) wrote most code, tests and docs; I review and defend them. Real AI defects found and fixed (docs/AI_AUDIT_LOG.md): a dead "pin code" exclusion (wrong slice length); a negation check that hid a real threat; apostrophe stripping that turned "we'll" into a subject-less modal; a PAN regex missing a valid type, plus a patch that silently did nothing; a regression caught only in the Linux container; patching seen misses, which flattered one benchmark without generalising.
