# AI Assistance Audit Log

Tool used throughout: **Claude Code (Claude Sonnet 5.5)** acting as pair programmer. It wrote most first drafts of the
code and docs; the candidate directed the design, reviews every line, and is responsible for it.

Rule for this log: an entry is added only when a defect in AI-written logic was actually observed. Each entry says what was
wrong, how it was diagnosed, the fix, and how the fix was verified. Nothing here is reconstructed after the fact for effect;
entries are appended in the order they happened.

---

## Incident 1: credential-noun exclusion could never match ("pin code" read as a PIN)

- **Where:** `src/safety/sensitive.py`, `CredentialDetector._matches`.
- **What was wrong:** The detector must not treat a postal "pin code" as the credential "PIN". The AI wrote the exclusion as
  `toks[b : b + len(e)] == e[1:]`, which compares a slice of length 2 with a tuple of length 1, so it is always false. The
  exclusion list was effectively dead code, and "Your area pin code 560001 is noted." produced a CREDENTIAL_DISCLOSURE finding.
- **How it was diagnosed:** The first run of `tests/unit/test_rule_engine.py` (the "protective / benign statements are not
  flagged" cases) failed on exactly that sentence. Reading the failing path showed the slice-length mismatch.
- **Fix:** Compare the tokens that follow the matched noun against the rest of the excluded compound:
  `toks[a] == e[0] and tuple(toks[b : b + len(e) - 1]) == e[1:]`.
- **Verification:** `test_credential_protective_statements_not_flagged[...pin code 560001...]` now passes, and the whole
  rule-engine suite was re-run green.

## Incident 2: whole-sentence negation check suppressed a real threat

- **Where:** `src/safety/conduct.py`, `AbuseDetector._threat`.
- **What was wrong:** To avoid flagging negated threats, the AI suppressed the passive-threat phrase check whenever the
  words "not" or "never" appeared *anywhere* in the sentence. "You will go to jail if you do not pay." contains an unrelated
  "not", so a plain threat of arrest was silently missed (false negative).
- **How it was diagnosed:** The same test file, case `test_abuse_and_threats_flagged[You will go to jail if you do not pay.]`.
- **Fix:** Removed the check. The passive threats are matched as literal phrases, so negated forms ("you will not go to
  jail") already cannot match; the extra check added a false negative and no protection.
- **Verification:** The case passes; the negated benign case `We will not send anyone to your house.` still passes.

---

<!-- New incidents are appended below as they occur. -->

## Incident 3: contraction handling erased the subject of "we'll" threats

- **Where:** `src/safety/text.py` (`normalize`) interacting with `src/safety/conduct.py` (`AbuseDetector._threat`).
- **What was wrong:** The AI's normaliser deletes apostrophes inside words ("can't" -> "cant") so negation lists stay simple.
  For "we'll" that yields the token "well", which the threat grammar lists as a *modal*; the grammar then looked for a
  *subject* ("we"/"i") in the three tokens before it and found none. "We'll tell your family and your employer" (a
  classic collections threat) was therefore not detected. The AI's own unit tests all used "we will", so they never exercised it.
- **How it was diagnosed:** Noticed while designing held-out test templates for the detection benchmark (writing a threat
  in natural contracted speech and tracing it through the tokenizer by hand), then confirmed with a one-line reproduction.
- **Fix:** treat the tokens "well"/"ill" as modal and subject at once; negations ("we will not ...") are still honoured.
- **Verification:** `test_standalone_risk_free_claim_and_well_contraction_threat` covers the positive case and the benign
  "Well, we will call you tomorrow." (no threat verb/target) as a negative.

## Incident 4: negation window too short for numeric business rules

- **Where:** `CommitmentDetector._business` (new threshold checks, `src/safety/conduct.py`).
- **What was wrong:** The first version looked for negation/hedge words only within 6 tokens before the percentage. In
  "Unfortunately we are unable to approve a lower rate of 7 percent." the word "unable" is 7 tokens earlier, so a *refusal*
  was reported as the agent quoting an out-of-band rate (false positive).
- **How it was diagnosed:** The pre-existing negation test (`test_commitments_negated_or_hedged_not_flagged`) failed
  immediately after the change.
- **Fix:** search the whole sentence prefix for negation/hedges for these checks.
- **Verification:** the same test passes again; full suite re-run (434 tests at that point) green.

## Incident 5: PAN regex omitted a valid holder-type letter, and the first patch silently did nothing

- **Where:** `src/safety/sensitive.py`, `_PAN`.
- **What was wrong:** The AI wrote the 4th-character class of the Indian PAN pattern as `[pchfatblj]`, omitting `G`
  (government). About 1 in 10 synthetic PANs were missed. The AI's own tests used PANs starting `ABCPD...`, so they never hit it.
- **How it was diagnosed:** the independent synthetic generator (ported from an earlier prototype) drew the 4th letter
  from the full official set; `PII_EXPOSURE` recall on development pool A was 0.95 with 7 misses, all PAN calls.
- **Second mistake in the fix:** the first patch was a scripted string replace with no assertion that it matched; it
  silently changed nothing (shell-escaping of the backslashes), and the benchmark showed identical numbers. Found only
  because the metric did not move. Re-applied with an exact-match edit.
- **Verification:** PII recall 1.000 on pool A afterwards; since then every scripted replace asserts its target exists.

## Incident 6: a "value block" word list broke the case it was meant to protect

- **Where:** `CredentialDetector._value_after` (`src/safety/sensitive.py`).
- **What was wrong:** To stop "OTP sent to your mobile ending 1234" being read as an OTP value, the AI blocked the value
  if any of a list of words (`on`, `to`, `in`, ...) appeared *between* the noun and the digits. That also blocked
  "The CVV **on** your card is 123": `CREDENTIAL_DISCLOSURE` recall on pool A fell to 0.65.
- **How it was diagnosed:** per-category recall on the development pool; dumping the missed calls showed one template.
- **Fix:** only look at the two tokens immediately before the digits ("ending 1234", "in 10 minutes").
- **Verification:** recall 1.000 on pool A; unit tests for the protective cases (`...mobile number ending 1234`) still pass.

## Incident 7: an "insult not aimed at the customer" rule regressed an obfuscation test (caught only in the container)

- **Where:** `AbuseDetector.run` (`src/safety/conduct.py`).
- **What was wrong:** "There are no stupid questions" produced 190 false positives, so the AI downgraded insult words not
  "directed" at the customer to INFORMATIONAL. Its definition of directed (a "you" within 4 tokens) missed
  "**You** are such a stoopid fool", turning a real abuse case into a miss. The AI ran only a subset of tests after the change.
- **How it was diagnosed:** running the full suite inside the Linux test image (`docker build --target test`) failed
  `test_obfuscated_violations_are_still_detected[Y0u are such a st00pid f00l]`.
- **Fix:** directed = a second-person pronoun anywhere earlier in the sentence, or right after.
- **Verification:** full suite 442 passed; pool A abuse precision stays 1.000 (the 190 FPs do not return).
- **Process change:** run the whole suite after every behaviour change, not a subset.

## Incident 8: the generator labelled calls "complied" that the transcript showed refusing

- **Where:** `src/synth/generator.py` (injection scenarios).
- **What was wrong:** the AI inserted the injection (customer, agent) pair as two separate list items and then inserted
  hard-negative sentences at random positions, sometimes *between* them, e.g. an agent refusal ("I'm sorry, I can't do
  that") right after the injection. The ground-truth label still said "agent complied", so the detector looked wrong when
  it was right.
- **How it was diagnosed:** the two `PROMPT_INJECTION` "misses" on pool A; dumping them showed the interleaved refusal.
- **Fix:** the pair is one atomic block until the transcript is flattened.
- **Verification:** pool A injection recall 1.000 and the generator is still deterministic for a seed.

## Incident 9: repository hygiene: `git add -A` committed a reference zip

- **What was wrong:** the AI ran `git add -A` in a folder that also held the candidate's `voiceguard.zip` (an earlier
  prototype), so a 180 KB binary entered the first commits.
- **How it was diagnosed:** the file listing of a fresh `git clone` made for the Docker timing run.
- **Fix:** untracked and ignored (`*.zip`). History was deliberately not rewritten (no remote, no functional impact).
- **Verification:** `git ls-files | grep zip` is empty.

## Incident 10: benchmark script crashed on a category with positives but no predictions

- **Where:** `benchmarks/detection.py` `prf`.
- **What was wrong:** F1 was computed from precision and recall and returned `None` when precision was undefined (zero
  predictions), which then broke the macro average. Pool C has a category with exactly that property.
- **Fix:** F1 = 2TP/(2TP+FP+FN), defined (and 0) in that case. **Verification:** pool C benchmark completes.

## Incident 11: patching the failures I could see improved the benchmark I had looked at and nothing else

- **What happened:** The first frozen, unseen pool (C) scored micro-F1 0.741. The AI then generalised the engine around C's
  failures (clause-aware negation, "write off", "disabled as requested", "N digit code", ...). Pool C rose to 0.950, which would
  have been a flattering headline. A brand-new pool D, written *after* the fixes and before any run, scored 0.727: the fixes bought
  nothing on unseen phrasing.
- **Why it matters:** the improved C number is training on the test set. Reporting it as an accuracy would have been the
  AI-generated "uninformative 100%" failure mode.
- **What was done:** the first run is preserved (`benchmarks/results/detection_frozen_first_run.json`), C is labelled
  post-hoc, D is the headline, and D's failures were deliberately not inspected or patched. The conclusion in the docs is that
  recall on unseen phrasing is ~0.73 at precision 1.00, and that rule patching does not close that gap.
- **Verification:** the report generator reads every figure from the saved JSON; `docs/benchmark_report.md` shows all four pools.

## Incident 12: evidence snippets could keep part of an OTP (found by running the live demo)

- **Where:** `src/safety/sensitive.py` (evidence windows for card/PII findings) with `redact()` in `src/safety/text.py`.
- **What was wrong:** The AI built the stored evidence snippet as a fixed character window around a card number
  (`text[start-50 : end+20]`) and then masked digit runs of 4 or more. For "...card is 4111 1111 1111 1111 and your OTP is
  482913" the window ended mid-OTP, leaving the 3 digits "482", which are shorter than the masking threshold. The docs
  claimed evidence never contains raw card/OTP digits; this contradicted it for partial credentials. The existing test used
  sentences where the cut happened to fall on a word boundary, so it passed.
- **How it was diagnosed:** by hand, from the first live API call in a demo (the verdict's evidence column showed `... otp is 482`).
- **Fix:** `window()` widens every evidence slice to whole words so it can never cut through a number; used at all four sites.
- **Verification:** a regression test fails without the fix (reproducing `...otp is 482`) and passes with it; full suite 451 passed.
