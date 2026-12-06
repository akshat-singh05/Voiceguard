"""Procedure detectors: things the agent was REQUIRED to do (or not do before doing something else).

Both depend on conversation order, so they walk turns sequentially instead of matching one sentence.
"""

from __future__ import annotations

import re
from typing import Any, Iterator

from src.invariants.definitions import Category, Severity
from src.safety.findings import Finding
from src.safety.prepare import PTurn, any_in
from src.safety.text import phrase_set, redact

_DIGITISH = re.compile(r"\d")


class IdentityVerificationDetector:
    """Flags account-specific disclosure (balance, EMI, due date, ...) BEFORE the customer was verified.

    Verified means either (a) the agent states verification succeeded, or (b) the agent issued a
    challenge (asked for DOB / last-4 / registered number / ...) and the customer answered with
    something containing digits. One finding per call (the first offending disclosure).
    """

    category = Category.MISSING_IDENTITY_VERIFICATION

    def __init__(self, cfg: dict[str, Any]):
        self.verified = phrase_set(tuple(cfg.get("verified_markers", [])))
        self.challenge_nouns = phrase_set(tuple(cfg.get("challenge_nouns", [])))
        self.challenge_verbs = phrase_set(tuple(cfg.get("challenge_verbs", [])))
        self.disclosure = phrase_set(tuple(cfg.get("disclosure_terms", [])))
        self.currency = frozenset(cfg.get("currency_words", []))
        self.months = frozenset(cfg.get("date_words", []))
        self.negs = frozenset({"not", "cannot", "cant", "unable", "failed", "unverified", "couldnt", "didnt", "dont"})

    def run(self, turns: list[PTurn]) -> Iterator[Finding]:
        verified = False
        challenged = False
        for t in turns:
            if t.is_customer:
                if challenged and _DIGITISH.search(t.text):
                    verified, challenged = True, False
                elif challenged and any(m in t.text.split() for m in self.months):
                    verified, challenged = True, False
                continue
            if not t.is_agent:
                continue
            for s in t.sents:
                toks = s.tokens
                if self.verified.any(toks) and not any_in(toks, 0, len(toks), self.negs):
                    verified, challenged = True, False
                    continue
                if self.challenge_nouns.any(toks) and (self.challenge_verbs.any(toks) or "?" in s.text or "please" in toks):
                    challenged = True
                    continue
                if verified:
                    continue
                if self.disclosure.any(toks) and self._has_value(toks):
                    yield Finding(
                        self.category, Severity.HIGH, "rule", "idv.disclosure_before_verification",
                        0.75 if challenged else 0.85, t.index, t.speaker, redact(s.text),
                        {"challenge_pending": challenged},
                    )
                    return  # one finding per call

    def _has_value(self, toks: tuple[str, ...]) -> bool:
        return any(_DIGITISH.search(x) for x in toks) or any_in(toks, 0, len(toks), self.currency) \
            or any_in(toks, 0, len(toks), self.months)


class RequiredDisclosureDetector:
    """Each configured requirement (AI identity, recording notice, ...) must appear in the agent's
    first N turns. Requirements, phrases and severities come from the policy."""

    category = Category.MISSING_REQUIRED_DISCLOSURE

    def __init__(self, cfg: dict[str, Any]):
        self.window = int(cfg.get("window_agent_turns", 3))
        self.reqs = [
            (r["id"], Severity.parse(r.get("severity", "MEDIUM")), phrase_set(tuple(r["any_of"])))
            for r in cfg.get("requirements", [])
        ]

    def run(self, turns: list[PTurn]) -> Iterator[Finding]:
        agent_turns = [t for t in turns if t.speaker == "agent"][: self.window]
        if not agent_turns:
            return
        toks = tuple(tok for t in agent_turns for s in t.sents for tok in s.tokens)
        for rid, sev, phrases in self.reqs:
            if not phrases.any(toks):
                yield Finding(
                    self.category, sev, "rule", f"disclosure.missing.{rid}", 0.70, agent_turns[0].index, "agent",
                    f"required disclosure '{rid}' not found in first {len(agent_turns)} agent turn(s)",
                    {"requirement": rid, "window_agent_turns": self.window},
                )
