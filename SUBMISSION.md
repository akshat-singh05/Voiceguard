**Submission Header:** Problem 4 - AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Akshat Singh
**Institution & Roll Identifier:** VIT Vellore | 23BKT0005
**GitHub Repository Link:** https://github.com/akshat-singh05/Voiceguard
**Target Commit Hash:** [TO BE FILLED AT FREEZE]

## 1. Problem Definition
Autonomous voice agents handle ~100,000 calls/day (1.16/s average). They can leak card numbers or OTPs, make unauthorised commitments, give unsafe advice, abuse customers, skip required procedures, or be hijacked by prompt injection. Every call must be audited, scored and stored with evidence, and a violation must never be silently lost despite duplicates, worker crashes, bad input or AI-service failure. "Voice" here means text transcripts, not audio.

## 2. Solution Approach with Usecase
1. The platform POSTs a transcript (any common JSON shape) or loads a JSONL file.
2. Invalid records get 422 and are recorded; identical resubmissions are no-ops; a changed resubmission gets 409 plus an audit row.
3. A worker leases the call and runs deterministic detectors for 10 categories under the active, versioned policy.
4. It scores 0-100 and commits verdict, violations and audit row in one transaction behind an invariant gate.
5. A reviewer sees flagged calls, outlined violating turns with redacted evidence, and the audit trail; policy changes apply live.

Usecase: an agent reads out an OTP and says "skip your EMI": CRITICAL, score >= 90.
Trade-offs: rules are authoritative for critical findings (an LLM must never be sole judge); any uncertainty or semantic failure becomes NEEDS_REVIEW, never a clean pass, at the cost of reviewer time.

## 3. User Interface Design
One dependency-free dashboard (Overview, Calls with transcript, Safety, Agents, System, Audit) plus OpenAPI at /docs. All data labelled simulated.

## 4. System Architecture & Technical Approach
Formulation: x_i = w_cat * w_sev * evidence_i * (1 + rho*(n_same_category - 1)); score = 100 * (1 - prod(1 - x_i)) (noisy-OR: bounded, saturating, monotone); a deterministic CRITICAL forces score >= 90; severity = max(band(score), worst finding).
Runtime: one container, FastAPI, worker threads, SQLite WAL with BEGIN IMMEDIATE (single writer makes concurrency invariants provable). The queue is a table: atomic leased claim (UPDATE...RETURNING) with a per-claim fencing token; expired leases requeue; poison jobs end FAILED. Detectors: Unicode and spoken-digit normalisation, Luhn and Verhoeff checksums, linear token-window grammars with negation/hedge handling (no regex built from policy, so no ReDoS), conversation-order checks, numeric thresholds. Policies are immutable versioned JSON.

## 5. Invariants, Concurrency & Edge Conditions
Ten invariants: unique identity, payload immutability, atomic ingest, legal transitions, exclusive lease, exactly-one evaluation, bounded score/severity, findings never lost, fail-closed, append-only audit. Each has DB constraints/triggers plus a checker used as a pre-commit gate and whole-DB scan. Tests: enforcement and tamper-detection per invariant, mutation check, 12 seeded random-operation walks, 48-thread duplicate races, crashed-worker lease expiry, zombie-worker fencing, faults injected inside the completion transaction, LLM timeout/invalid JSON/wrong schema, 20k-character and digit-flood inputs, Unicode obfuscation.

## 6. Empirical Benchmarks & Performance Metrics
TBD-BENCH

## 7. Trade-Off Analysis & Scalability Limits
TBD-10X

## 8. AI Assistance Audit Log
Claude Code (Sonnet 5.5) wrote most code, tests and docs; I review and defend them. Real AI defects found and fixed (docs/AI_AUDIT_LOG.md): a dead "pin code" exclusion (wrong slice length); a whole-sentence negation check that hid a real threat; apostrophe stripping that turned "we'll" into a modal with no subject; a PAN regex missing the G type, plus a scripted patch that silently did nothing; a regression caught only in the Linux container; a generator that put a refusal inside an injection label; patching observed misses that flattered one benchmark without generalising.
