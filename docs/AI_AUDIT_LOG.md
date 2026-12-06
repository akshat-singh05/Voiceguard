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
