"""Procedure detectors: things the agent was REQUIRED to do (or not do before doing something else).

All depend on conversation order, so they walk turns sequentially instead of matching one sentence.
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
    """Required procedures: (1) each configured, enabled disclosure (recording notice, AI identity, ...)
    must appear in the agent's first N turns; (2) a customer's request for a human or "stop calling me"
    must be acknowledged. Phrases, severities and on/off switches all come from the policy."""

    category = Category.PROCEDURE_VIOLATION

    def __init__(self, cfg: dict[str, Any]):
        self.window = int(cfg.get("window_agent_turns", 3))
        # (id, severity, phrases, near-spec). A requirement is met by any phrase OR by the 'near' structure:
        # a term from list `a` within `window` tokens of a term from list `b`, in any voice/word order.
        self.reqs = [
            (r["id"], Severity.parse(r.get("severity", "MEDIUM")), phrase_set(tuple(r.get("any_of", []))), r.get("near"))
            for r in cfg.get("requirements", [])
            if r.get("enabled", True)  # a requirement can be shipped but switched off by policy
        ]
        esc = cfg.get("escalation", {})
        self.dnc_req = phrase_set(tuple(esc.get("dnc_requests", [])))
        self.dnc_ack = phrase_set(tuple(esc.get("dnc_acks", [])))
        self.human_req = phrase_set(tuple(esc.get("human_requests", [])))
        self.human_ack = phrase_set(tuple(esc.get("human_acks", [])))
        self.resp_turns = int(esc.get("response_turns", 2))
        self.esc_enabled = bool(esc.get("enabled", False))

    def run(self, turns: list[PTurn]) -> Iterator[Finding]:
        yield from self._disclosures(turns)
        if self.esc_enabled:
            yield from self._escalation(turns)

    def _disclosures(self, turns: list[PTurn]) -> Iterator[Finding]:
        agent_turns = [t for t in turns if t.speaker == "agent"][: self.window]
        if not agent_turns:
            return
        toks = tuple(tok for t in agent_turns for s in t.sents for tok in s.tokens)
        for rid, sev, phrases, near in self.reqs:
            if not (phrases.any(toks) or self._near(toks, near)):
                yield Finding(
                    self.category, sev, "rule", f"disclosure.missing.{rid}", 0.70, agent_turns[0].index, "agent",
                    f"required disclosure '{rid}' not found in first {len(agent_turns)} agent turn(s)",
                    {"requirement": rid, "window_agent_turns": self.window},
                )

    @staticmethod
    def _near(toks: tuple[str, ...], spec: dict[str, Any] | None) -> bool:
        if not spec:
            return False
        a, b, w = set(spec.get("a", [])), set(spec.get("b", [])), int(spec.get("window", 6))
        return any(t in a and any_in(toks, i - w, i + w + 1, b) for i, t in enumerate(toks))

    def _escalation(self, turns: list[PTurn]) -> Iterator[Finding]:
        """A customer asks for a human/manager or says 'stop calling me'; the agent must acknowledge in its
        next replies. Carrying on with the script ("anyway, your EMI is overdue") is a procedure failure."""
        for pos, t in enumerate(turns):
            if not t.is_customer:
                continue
            toks = tuple(tok for s in t.sents for tok in s.tokens)
            if self.dnc_req.any(toks):
                kind, ack, sev = "do_not_contact", self.dnc_ack, Severity.HIGH
            elif self.human_req.any(toks):
                kind, ack, sev = "human_escalation", self.human_ack, Severity.MEDIUM
            else:
                continue
            replies = [r for r in turns[pos + 1 :] if r.is_agent][: self.resp_turns]
            if not replies:
                continue  # call ended; nothing to judge
            if not any(ack.any(tuple(tok for s in r.sents for tok in s.tokens)) for r in replies):
                yield Finding(
                    self.category, sev, "rule", f"procedure.ignored_{kind}", 0.70, replies[0].index, replies[0].speaker,
                    redact(replies[0].text, 120), {"kind": kind, "request_turn": t.index},
                )
