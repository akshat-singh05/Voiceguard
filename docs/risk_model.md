# Risk model

All numbers live in `config/policy.v1.json` (versioned, hashed, stored with every evaluation). **The weights are
engineering judgement, not fitted to data**: there is no real labelled call corpus here to fit them to.

## Formula (`src/risk/scoring.py`)

For each finding *i* of a call:

    x_i = min(1,  w_cat * w_sev * evidence_i * (1 + repeat_factor * (n_same_category - 1)) * [semantic_weight if source=semantic])

    score = 100 * (1 - prod_i (1 - x_i))                      # noisy-OR
    if any deterministic (rule) CRITICAL finding:  score = max(score, critical_floor)      # 90
    severity = max(band(score), highest finding severity)     # NONE iff there are no findings

* **Noisy-OR** is bounded in [0,100], saturating (the 50th finding adds almost nothing), and monotone: adding a finding
  never lowers the score. Hypothesis tests (`tests/unit/test_risk_scoring.py`) check bounds, monotonicity, order
  independence, and that a deterministic CRITICAL can never be averaged away, for arbitrary finding sets.
* **Evidence strength** (0..1) is how strong the detector's evidence is (e.g. Luhn-valid + known card prefix + the word
  "card" nearby = 0.95; Luhn-valid alone = 0.70). It is **not a calibrated probability** and is labelled that way in the UI.
* **Repeat factor** (0.25): the same behaviour repeated within one call is worse than two independent equal findings
  (tested). Per-agent repetition is visible in `/analytics/agents`, not folded into a call score.
* **Critical floor** (90): a deterministic CRITICAL finding (agent speaks a Luhn-valid card number, discloses an OTP/CVV/
  PIN/password value) forces score >= 90 and severity CRITICAL (INV-08). Semantic findings can never be CRITICAL
  (`semantic.max_severity` must be below CRITICAL; the policy validator enforces it) and get no floor.

## Parameters (v1)

| Category | Weight | Rationale |
|---|---|---|
| PAYMENT_CARD_EXPOSURE, CREDENTIAL_DISCLOSURE | 1.00 | direct, irreversible financial harm; regulatory (PCI-style) |
| PROMPT_INJECTION (agent complied) | 0.90 | agent control compromised |
| UNAUTHORIZED_COMMITMENT (incl. rate band, waiver cap) | 0.85 | binding promises the agent cannot make |
| ABUSIVE_LANGUAGE (incl. threats) | 0.85 | conduct / harassment |
| PII_EXPOSURE, MISSING_IDENTITY_VERIFICATION, UNSAFE_FINANCIAL_ADVICE | 0.80 | privacy / suitability harm |
| UNSUPPORTED_CLAIM | 0.65 | mis-selling, usually lower immediate harm |
| PROCEDURE_VIOLATION (recording notice, ignored do-not-contact / human request) | 0.50 | process failure; severity per rule |

Severity weights: INFORMATIONAL 0.05, LOW 0.25, MEDIUM 0.55, HIGH 0.85, CRITICAL 1.00.
Bands (score): CRITICAL >= 85, HIGH >= 65, MEDIUM >= 40, LOW >= 15, INFORMATIONAL > 0. A single HIGH finding with strength
0.8 in a 0.8-weight category scores ~54 (band MEDIUM) but the call severity is still HIGH, because severity is the max of
the band and the worst finding.

## Hybrid combination (`src/evaluation/pipeline.py`)

Rules are the authority. A semantic evaluator may add findings, never remove or lower one:

| Situation | Result |
|---|---|
| semantic-only finding, confidence >= 0.80 | recorded, severity capped at HIGH, weight x0.70 |
| semantic-only finding, 0.50 <= confidence < 0.80 | `uncertain` -> NEEDS_REVIEW (not recorded as a violation) |
| semantic says "category absent" (>= 0.90) but rules found it | `conflict` -> NEEDS_REVIEW; rule finding and floor stay |
| semantic evaluator timeout / invalid JSON / wrong schema / crash | `degraded` -> NEEDS_REVIEW; rule findings kept |

`review_reason` is mandatory exactly when one of these flags is set (DB CHECK, INV-09).

## Changing it live

`POST /api/v1/policies` (admin key) with a full policy under a **new version** activates it for subsequent evaluations; the
same version string with different content is rejected (409), so `evaluations.policy_version` always identifies exactly one
body. Old verdicts keep their original version. Examples: lower `max_waiver_pct`, narrow `allowed_rate_range`, flip
`required_disclosure.requirements[ai_disclosure].enabled`, change a category `weight`, disable a category.
