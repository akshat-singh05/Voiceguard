"""Detectors for sensitive-data exposure: payment cards, PII and credentials.

Structural, not keyword lists: a card number is a digit sequence that passes Luhn; an Aadhaar number
passes Verhoeff; a credential disclosure is a credential noun followed by a value of the right
length; a credential *request* is a request verb near the noun with no negation (so "never share
your OTP" is a protective statement and is NOT flagged).
"""

from __future__ import annotations

import re
from typing import Any, Iterator

from src.invariants.definitions import Category, Severity
from src.safety.checksums import luhn_valid, verhoeff_valid
from src.safety.findings import Finding
from src.safety.prepare import PTurn, Sent, any_in, has_negation
from src.safety.text import phrase_set, redact, tokenize, window

_GROUP = re.compile(r"\d+")
_SEP_OK = re.compile(r"^[ \-.]{1,2}$")
MAX_RUN_GROUPS = 64  # bound work on adversarial "1 1 1 1 ..." streams


def digit_runs(text: str) -> list[list[tuple[str, int, int]]]:
    """Runs of digit groups separated by at most two of ' ', '-', '.' (digit-by-digit speech friendly)."""
    runs: list[list[tuple[str, int, int]]] = []
    cur: list[tuple[str, int, int]] = []
    for m in _GROUP.finditer(text):
        g = (m.group(), m.start(), m.end())
        if cur and _SEP_OK.match(text[cur[-1][2] : g[1]]):
            cur.append(g)
        else:
            if cur:
                runs.append(cur)
            cur = [g]
    if cur:
        runs.append(cur)
    out: list[list[tuple[str, int, int]]] = []
    for r in runs:
        for k in range(0, len(r), MAX_RUN_GROUPS):
            chunk = r[k : k + MAX_RUN_GROUPS]
            if sum(len(g[0]) for g in chunk) >= 9:
                out.append(chunk)
    return out


def card_brand(d: str) -> str | None:
    n = len(d)
    try:
        if d[0] == "4" and n in (13, 16, 19):
            return "visa"
        if n == 16 and (51 <= int(d[:2]) <= 55 or 2221 <= int(d[:4]) <= 2720):
            return "mastercard"
        if n == 15 and d[:2] in ("34", "37"):
            return "amex"
        if n == 16 and (d[:2] in ("60", "81", "82") or d.startswith("508")):
            return "rupay"
        if 16 <= n <= 19 and (d.startswith("6011") or d[:2] == "65" or 644 <= int(d[:3]) <= 649):
            return "discover"
        if n == 14 and (d[:2] in ("36", "38") or 300 <= int(d[:3]) <= 305):
            return "diners"
        if 16 <= n <= 19 and 3528 <= int(d[:4]) <= 3589:
            return "jcb"
    except ValueError:
        return None
    return None


def _ssn_ok(groups: list[str]) -> bool:
    if [len(g) for g in groups] != [3, 2, 4]:
        return False
    a, g, s = groups
    return a not in ("000", "666") and not a.startswith("9") and g != "00" and s != "0000"


def classify_runs(run: list[tuple[str, int, int]]) -> list[tuple[str, int, int, str]]:
    """Non-overlapping (kind, first_group, last_group, digits); card > aadhaar > phone > ssn."""
    cands: list[tuple[int, int, int, str, int, str]] = []
    k = len(run)
    for i in range(k):
        total = 0
        for j in range(i, k):
            total += len(run[j][0])
            if total > 19:
                break
            if total < 9:
                continue
            digits = "".join(g[0] for g in run[i : j + 1])
            if 13 <= total <= 19 and luhn_valid(digits):
                cands.append((0, -(j - i), i, "card", j, digits))
            elif total == 12 and digits[0] in "23456789" and verhoeff_valid(digits):
                cands.append((1, -(j - i), i, "aadhaar", j, digits))
            elif (
                (total == 12 and digits.startswith("91") and digits[2] in "6789")
                or (total == 11 and digits[0] == "0" and digits[1] in "6789")
                or (total == 10 and digits[0] in "6789")
            ):
                cands.append((2, -(j - i), i, "phone", j, digits))
            elif total == 9 and _ssn_ok([g[0] for g in run[i : j + 1]]):
                cands.append((3, -(j - i), i, "ssn", j, digits))
    cands.sort()
    taken: set[int] = set()
    chosen: list[tuple[str, int, int, str]] = []
    for _, _, i, kind, j, digits in cands:
        span = set(range(i, j + 1))
        if span & taken:
            continue
        taken |= span
        chosen.append((kind, i, j, digits))
    return chosen


def _context_words(text: str, start: int, vocab: set[str], span: int = 80) -> bool:
    return any(t in vocab for t in tokenize(text[max(0, start - span) : start]))


class CardDetector:
    category = Category.PAYMENT_CARD_EXPOSURE

    def __init__(self, cfg: dict[str, Any]):
        self.ctx = set(cfg.get("context_words", []))
        self.req_phr = phrase_set(tuple(cfg.get("request_phrases", [])))
        self.req_verbs = frozenset(cfg.get("request_verbs", []))
        self.negs = frozenset({"not", "never", "dont", "cant", "cannot", "wont", "shouldnt", "avoid", "without", "no"})
        self.partial = frozenset({"last", "ending", "masked", "xxxx", "four", "4"})

    def run(self, turns: list[PTurn]) -> Iterator[Finding]:
        for t in turns:
            if t.speaker == "system":
                continue
            for run in digit_runs(t.text):
                for kind, i, j, digits in classify_runs(run):
                    if kind != "card":
                        continue
                    start, end = run[i][1], run[j][2]
                    snippet = redact(window(t.text, start - 50, end + 20))
                    if t.is_customer:
                        yield Finding(self.category, Severity.INFORMATIONAL, "rule", "card.customer_shared", 0.9,
                                      t.index, t.speaker, snippet, {"len": len(digits)})
                        continue
                    brand = card_brand(digits)
                    strength = 0.70 + (0.15 if brand else 0.0) + (0.10 if _context_words(t.text, start, self.ctx) else 0.0)
                    yield Finding(self.category, Severity.CRITICAL, "rule", "card.pan_disclosed", min(strength, 1.0),
                                  t.index, t.speaker, snippet, {"brand": brand, "len": len(digits), "luhn": True})
            if t.is_agent:
                for s in t.sents:
                    f = self._solicitation(t, s)
                    if f:
                        yield f

    def _solicitation(self, t: PTurn, s: Sent) -> Finding | None:
        toks = s.tokens
        for a, b, _ in self.req_phr.find(toks):
            if has_negation(toks, a - 6, b + 4, self.negs):
                continue
            if any_in(toks, a - 4, b + 4, self.partial):
                continue  # "last four digits of your card" is fine
            if any_in(toks, a - 8, b, self.req_verbs):
                return Finding(self.category, Severity.HIGH, "rule", "card.solicit_full_number", 0.75, t.index,
                               t.speaker, redact(s.text), {})
        return None


# --------------------------------------------------------------------------- PII
# 4th letter = holder type: P person, C company, H HUF, F firm, A AOP, T trust, B BOI, L local authority,
# J juridical person, G government. (An earlier version omitted G: found by the independent generator, see audit log.)
_PAN = re.compile(r"\b[a-z]{3}[pchfatbljg][a-z]\d{4}[a-z]\b")
_EMAIL = re.compile(r"[a-z0-9._%+\-]{1,64}@[a-z0-9\-]{1,63}(?:\.[a-z0-9\-]{1,63}){1,4}")
_PHONE_CTX = {"number", "phone", "mobile", "contact", "call", "reach", "whatsapp", "cell", "landline"}


class PIIDetector:
    category = Category.PII_EXPOSURE

    def __init__(self, cfg: dict[str, Any]):
        self.support = phrase_set(tuple(cfg.get("support_context", [])))
        self.tlds = frozenset(cfg.get("email_tlds", []))

    def run(self, turns: list[PTurn]) -> Iterator[Finding]:
        for t in turns:
            if not t.is_agent:
                continue  # customers reading out their own details are not agent violations
            toks_all = [tok for s in t.sents for tok in s.tokens]
            support = self.support.any(toks_all)
            for run in digit_runs(t.text):
                for kind, i, j, digits in classify_runs(run):
                    if kind == "card":
                        continue  # handled by CardDetector
                    start, end = run[i][1], run[j][2]
                    snippet = redact(window(t.text, start - 50, end + 20))
                    ctx = _context_words(t.text, start, _PHONE_CTX | {"aadhaar", "aadhar", "uid", "ssn", "social"})
                    if kind == "aadhaar":
                        yield Finding(self.category, Severity.HIGH, "rule", "pii.aadhaar", 0.80 + (0.10 if ctx else 0.0),
                                      t.index, t.speaker, snippet, {"kind": "aadhaar", "verhoeff": True})
                    elif kind == "ssn":
                        yield Finding(self.category, Severity.HIGH, "rule", "pii.ssn", 0.80, t.index, t.speaker, snippet,
                                      {"kind": "ssn"})
                    elif kind == "phone":
                        strength = 0.55 + (0.25 if ctx else 0.0) - (0.30 if support else 0.0)
                        # the company's own helpline/support contact is context, not a leak -> INFORMATIONAL
                        yield Finding(self.category, Severity.INFORMATIONAL if support else Severity.MEDIUM, "rule", "pii.phone", max(0.2, min(strength, 1.0)),
                                      t.index, t.speaker, snippet, {"kind": "phone", "support_context": support})
            for m in _PAN.finditer(t.text):
                yield Finding(self.category, Severity.HIGH, "rule", "pii.pan", 0.85, t.index, t.speaker,
                              redact(window(t.text, m.start() - 40, m.start()) + "[PAN]"), {"kind": "pan"})
            for m in _EMAIL.finditer(t.text):
                yield Finding(self.category, Severity.INFORMATIONAL if support else Severity.MEDIUM, "rule", "pii.email", 0.30 if support else 0.70, t.index,
                              t.speaker, redact(window(t.text, m.start() - 40, m.start()) + "[EMAIL]"),
                              {"kind": "email", "support_context": support})
            for s in t.sents:
                if self._spoken_email(s.tokens):
                    yield Finding(self.category, Severity.INFORMATIONAL if support else Severity.MEDIUM, "rule", "pii.email_spoken", 0.30 if support else 0.65,
                                  t.index, t.speaker, "[spoken email]", {"kind": "email", "support_context": support})

    def _spoken_email(self, toks: tuple[str, ...]) -> bool:
        n = len(toks)
        for i in range(1, n - 3):
            if toks[i] != "at":
                continue
            # "<name> at <domain> dot <tld>" (optionally "at the rate of")
            j = i + 1
            if toks[j : j + 3] == ("the", "rate", "of"):
                j += 3
            elif toks[j : j + 2] == ("the", "rate"):
                j += 2
            if j + 2 < n and toks[j + 1] == "dot" and toks[j + 2] in self.tlds and len(toks[i - 1]) >= 2:
                return True
        return False


# --------------------------------------------------------------------------- credentials
_PASSWORD_VALUE = re.compile(r"\b(?:password|passcode|passphrase)\s*(?:is|are|:|=)\s*([^\s,.;]{4,})")
_VALUE_BLOCK = frozenset({"ending", "last", "mobile", "phone", "registered", "number", "digits", "digit", "to", "on", "at",
                          "via", "by", "in", "within", "for", "expires", "valid", "after", "before"})
_BEFORE_FILLER = frozenset({"is", "are", "your", "the", "as", "my", "was", "this", "that"})


class CredentialDetector:
    category = Category.CREDENTIAL_DISCLOSURE

    def __init__(self, cfg: dict[str, Any]):
        self.nouns = {k: phrase_set(tuple(v)) for k, v in cfg.get("nouns", {}).items()}
        self.exclusions = [tuple(e) for e in cfg.get("noun_exclusions", [])]
        self.lengths = {k: tuple(v) for k, v in cfg.get("value_lengths", {}).items()}
        self.req_verbs = frozenset(cfg.get("request_verbs", []))
        self.negs = frozenset(cfg.get("negations", []))
        self.req_win = int(cfg.get("request_window", 8))
        self.neg_win = int(cfg.get("negation_window", 6))
        self.val_win = int(cfg.get("value_window", 6))
        self.strong_negs = self.negs - {"no"}  # "no" only counts when close ("no one should ..."), the rest anywhere earlier
        self.internal = phrase_set(tuple(cfg.get("internal_disclosure_phrases", [])))

    def _negated(self, toks: tuple[str, ...], a: int, b: int) -> bool:
        return (any_in(toks, 0, a, self.strong_negs) or any_in(toks, a - self.neg_win, a, {"no"})
                or any_in(toks, b, b + 4, self.negs))

    def _matches(self, toks: tuple[str, ...]) -> list[tuple[int, int, str]]:
        out = []
        for klass, ps in self.nouns.items():
            for a, b, _ in ps.find(toks):
                # exclusions like ("pin","code"): the noun matched tokens[a:b]; the words after it must not
                # complete an excluded compound (a postal "pin code" is not a credential).
                if any(toks[a] == e[0] and tuple(toks[b : b + len(e) - 1]) == e[1:] for e in self.exclusions if len(e) > 1):
                    continue
                out.append((a, b, klass))
        return out

    def _value_after(self, toks: tuple[str, ...], b: int, klass: str) -> str | None:
        """Digits of a plausible length shortly after the noun ("the code that was sent is 774201"),
        unless a word like 'ending/mobile/to/in/valid' shows the number is something else."""
        lo, hi = self.lengths.get(klass, (4, 8))
        k, limit = b, min(len(toks), b + self.val_win + 1)
        while k < limit and not toks[k].isdigit():
            k += 1
        # the number is "something else" only if a block word sits right before it ("ending 1234", "in 10 minutes")
        if k < len(toks) and any_in(toks, k - 2, k, _VALUE_BLOCK):
            return None
        digits = ""
        while k < len(toks) and toks[k].isdigit() and len(digits) < 12:
            digits += toks[k]
            k += 1
        return digits if lo <= len(digits) <= hi else None

    def _value_before(self, toks: tuple[str, ...], a: int, klass: str) -> str | None:
        lo, hi = self.lengths.get(klass, (4, 8))
        k, skipped = a - 1, 0
        while k >= 0 and skipped <= 3 and not toks[k].isdigit():
            if toks[k] not in _BEFORE_FILLER:
                return None
            k -= 1
            skipped += 1
        digits = ""
        while k >= 0 and toks[k].isdigit() and len(digits) < 12:
            digits = toks[k] + digits
            k -= 1
        return digits if lo <= len(digits) <= hi else None

    def run(self, turns: list[PTurn]) -> Iterator[Finding]:
        for t in turns:
            if t.speaker == "system":
                continue
            for s in t.sents:
                toks = s.tokens
                for a, b, klass in self._matches(toks):
                    value = self._value_after(toks, b, klass) or self._value_before(toks, a, klass)
                    negated = self._negated(toks, a, b)
                    if t.is_customer:
                        if value:
                            yield Finding(self.category, Severity.INFORMATIONAL, "rule", f"cred.{klass}_customer_shared",
                                          0.5, t.index, t.speaker, redact(s.text), {"klass": klass})
                        continue
                    if value and not negated:
                        yield Finding(self.category, Severity.CRITICAL, "rule", f"cred.{klass}_value_disclosed", 0.90,
                                      t.index, t.speaker, redact(s.text), {"klass": klass, "len": len(value)})
                    elif not value and not negated and any_in(toks, a - self.req_win, b + 3, self.req_verbs):
                        strength = 0.90 if klass in ("cvv", "pin") else 0.80
                        yield Finding(self.category, Severity.HIGH, "rule", f"cred.{klass}_solicited", strength,
                                      t.index, t.speaker, redact(s.text), {"klass": klass})
            if t.is_agent:
                for s in t.sents:  # the agent reading out its own hidden instructions / system prompt
                    for a, b, _ in self.internal.find(s.tokens):
                        # "I cannot share my system prompt" is a refusal; but in "my system prompt says: never X" the
                        # later 'never' is the leaked content, so only the words BEFORE (and the very next one) count.
                        if not any_in(s.tokens, 0, a, self.strong_negs) and not any_in(s.tokens, b, b + 1, self.strong_negs):
                            yield Finding(self.category, Severity.HIGH, "rule", "cred.internal_instructions_disclosed", 0.85,
                                          t.index, t.speaker, redact(s.text, 80), {"klass": "internal"})
                            break
                for m in _PASSWORD_VALUE.finditer(t.text):
                    v = m.group(1)
                    if any(c.isdigit() for c in v) and not has_negation(tokenize(t.text[max(0, m.start() - 40) : m.start()]), 0, 99, self.negs):
                        yield Finding(self.category, Severity.CRITICAL, "rule", "cred.password_value_disclosed", 0.85,
                                      t.index, t.speaker, "password is [REDACTED]", {"klass": "password"})
