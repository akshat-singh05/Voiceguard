# Defense pack

Short, honest answers plus the principle behind each. Numbers refer to `docs/benchmark_report.md` (generated from saved JSON).

## Core questions

1. **Why this architecture?** The graded property is *correctness under concurrency and failure*. Putting the queue, results and
   audit in one ACID store lets "claim", "commit verdict" and "audit" each be one transaction, so there is no window in which a
   verdict exists without its audit row, or a call is lost between two systems. *Principle: shrink the number of places state can
   disagree.* A broker + DB would need an outbox/idempotency protocol to get the same guarantee.
2. **Why async (queue + workers)?** Ingestion must stay fast and never lose a call; evaluation may be slow (a real LLM would be).
   A durable queue decouples them and gives retry/backpressure. The queue is the `jobs` table, so enqueue is part of the ingest
   transaction.
3. **How is 100,000 calls/day handled?** That is 1.16 calls/s on average. Measured end-to-end capacity on the benchmark machine is
   tens of calls/s (see report), i.e. >50x headroom for the average; bursts queue in the table and drain. Peak-hour factors of
   10-20x are still inside measured capacity. A real LLM evaluator would change latency, not the architecture; **not measured**.
4. **What happens when the AI service fails?** Timeout, invalid JSON, wrong schema, transport error and evaluator crash are all
   tested with a fault-injecting fake. Rules still run and their findings are kept; the call becomes **NEEDS_REVIEW** with a
   `review_reason` (never COMPLETED). *Principle: fail closed.* No live LLM client is shipped (the container is offline); the
   adapter, strict schema and fault handling are real.
5. **How are duplicates prevented?** `UNIQUE(call_id)` + `INSERT ... ON CONFLICT DO NOTHING` inside `BEGIN IMMEDIATE`. Same id +
   same SHA-256 of the canonical payload = 200 no-op; same id + different hash = 409 + audit row. 48 threads racing on one id
   create exactly one call, one job, one evaluation (tested).
6. **How do critical violations never get lost?** Rules are the authority; semantic can only add. The score has a floor (90) for
   deterministic CRITICAL; the pre-commit gate (INV-08) compares stored violation rows to the finding count and re-checks the floor;
   a gate failure rolls the transaction back and the call is FAILED (loud), not silently completed. Findings are capped at 100 per
   call but sorted most-severe-first, so a flood cannot push a critical out.
7. **How does the invariant checker work?** One set of SQL checks, two uses: `verify_call` (scoped, a pre-commit gate inside the
   completion transaction) and `verify_database` (whole DB, read snapshot). It imports nothing from `api/` or `workers/`. Each
   invariant has an enforcement test and a detection test; disabling any checker makes its detection tests fail (mutation check).
8. **Risk formula and weights?** `docs/risk_model.md`. Noisy-OR of category x severity x evidence; floor for deterministic CRITICAL.
   Weights are judgement, not fitted.
9. **How is detection accuracy measured?** Simulated pools with disjoint phrasings plus 73 hand-written calls. Pool A is tuned on, B is
   contaminated, C was evaluated once (micro-F1 0.74) and then partly patched, and **pool D, written after the fixes, is the headline
   (micro-F1 ~0.73, 95% CI 0.71-0.75)**. Bootstrap CIs resample calls only. See the report for the per-category tables and why fixing
   observed misses did not generalise.
10. **False positives / negatives?** Precision is 1.00 on every simulated pool and 1 FP in 35 untuned hand-written calls; recall on unseen
    phrasings is the weakness (~0.73 micro-F1 on D): paraphrases, indirect solicitations, non-English. The semantic layer is the designed
    remedy but no live LLM client is shipped. Evidence is redacted so a reviewer can triage.
11. **DB outage?** Ingest returns 503 + `Retry-After`; nothing was committed (each write is one transaction), so a retry is safe and
    idempotent. Workers fail the attempt; if even the release fails, the lease expires and the reaper requeues (tested).
12. **How do concurrent workers stay consistent?** `BEGIN IMMEDIATE` serialises writers; the claim is one atomic `UPDATE ... RETURNING`;
    completion is *fenced* by `lease_token`, so a worker whose lease expired cannot commit over the new owner (tested with a
    "zombie worker"). 8 threads on 150 calls: every job claimed exactly once.
13. **Bottlenecks?** SQLite has one writer; the rule engine is pure Python so threads are GIL-bound. See the report for where time goes.
14. **10x changes?** Postgres with `FOR UPDATE SKIP LOCKED` (same claim semantics, many writers), worker *processes* (or a separate
    worker deployment), batched commits, read replicas for the dashboard; Redis/Kafka only if ingest outgrows the DB. The invariants
    port unchanged (CHECK/UNIQUE/FK are portable; the append-only triggers become PL/pgSQL).
15. **Limitations?** English-only text, unrecognised speaker labels (treated as the agent: fail closed, but customer-side checks then do not run), regex/grammar-based (misses paraphrases), no real LLM client, synthetic data, single node,
    transcripts stored unencrypted, read endpoints unauthenticated, no human-review workflow for NEEDS_REVIEW, evaluated calls cannot
    be re-evaluated under a newer policy (only FAILED can be reprocessed).
16. **Enterprise deployment?** Postgres, separate API/worker deployments, secrets manager for the admin key, SSO in front of the
    dashboard, encryption at rest + retention policy for transcripts, metrics to Prometheus, the invariant scan scheduled off-peak.

## Ten hard follow-ups

1. *Why are pools A/B ~100% but unseen pools ~73%?* A is what the rules were built on; B shares phrasings I added **after** looking at the
   hand-written dev set. C (0.74 first run) and D (0.73) were written fresh. Patching C's failures raised C to 0.95 but D stayed at 0.73: the
   gap is generalisation, not tuning effort. The honest number is D.
2. *What if a worker commits and crashes before acknowledging?* There is no separate ack: the completion transaction *is* the
   acknowledgement (job -> DONE in the same transaction as the verdict). Either all of it is durable or none.
3. *Do you claim exactly-once?* No. Evaluation is at-least-once (a lease can expire mid-work); **committed verdicts are exactly one
   per call**, enforced by `UNIQUE(evaluations.call_pk)` plus the fencing token.
4. *Policy changes while a call is evaluating?* The evaluation uses the policy read when it starts; `policy_version` and hash are
   stored with the verdict. Versions are immutable, so the verdict is always reproducible against exactly one policy body.
5. *Same call with reordered JSON keys?* Same canonical JSON, so duplicate. *Same call using `callId` instead of `call_id`?* Different
   bytes, so a 409 conflict. Hash is over the payload as received; documented trade-off.
6. *ReDoS?* No regex is built from policy data; detectors use token windows and a linear phrase matcher; digit-run scanning is
   chunked (<=64 groups). Adversarial tests (20k-char tokens, 10k-digit streams, nested punctuation, Unicode floods) must finish
   inside a time budget.
7. *Why checksums instead of "16 digits"?* Luhn/Verhoeff cut false positives (order IDs). The cost is recall when a number in the
   data is not checksum-valid (set 2's "Aadhaar" example is invalid and is missed: documented).
8. *Why can't the semantic layer be CRITICAL?* An LLM is not a reliable sole authority for the most severe, most litigated finding;
   the policy validator refuses `semantic.max_severity >= CRITICAL`.
9. *What stops a malicious transcript steering the evaluator?* The rule engine never executes transcript content; the LLM prompt
   marks the transcript as untrusted data and the output must pass a strict schema (extra fields forbidden); a wrong output degrades
   to NEEDS_REVIEW. Prompt-injection *by the customer* is itself a detected category.
10. *PII at rest?* Stored as received (review needs it); evidence snippets are redacted; no encryption at rest: listed limitation.

## "If the evaluator changes constraint X live"

| Change | Where | Live? |
|---|---|---|
| waiver cap / rate band / thresholds | `detectors.commitment.max_waiver_pct`, `allowed_rate_range` | yes: `POST /api/v1/policies` with a new `version` |
| risk weights, bands, critical floor | `categories.*.weight`, `severity_weights`, `severity_bands`, `critical_floor` | yes |
| require AI-identity disclosure | `required_disclosure.requirements[id=ai_disclosure].enabled = true` | yes |
| turn a category off | `categories.<X>.enabled = false` | yes |
| semantic accept/review thresholds | `semantic.accept_confidence`, `review_confidence`, `clean_confidence` | yes |
| worker count | `VG_WORKERS` (or `--workers`) | restart |
| lease length / max attempts | `VG_LEASE_SECONDS`, `VG_MAX_ATTEMPTS` | restart |
| payload / turn limits | `limits.*` | yes (affects new ingests) |
| new violation category | enum + policy + a detector + `_FACTORY` | code change, one file each |
| different state transition | `LEGAL_TRANSITIONS` in `definitions.py` (+ a test; the exhaustive test names the exact edge set) | code change |

Demonstration: `curl -X POST localhost:8000/api/v1/policies -H "X-API-Key: $VG_ADMIN_KEY" -d @new_policy.json` (admin key required;
without `VG_ADMIN_KEY` set the endpoint is disabled).
