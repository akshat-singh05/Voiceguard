"""Text normalisation, tokenisation and phrase matching shared by all detectors.

Adversarial-input handling lives here, in one place:
  * NFKC (fullwidth/compat forms), zero-width + bidi control removal, casefold
  * Cyrillic/Greek lookalike letters folded to Latin
  * non-ASCII decimal digits (Devanagari, Arabic-Indic, ...) folded to ASCII
  * spoken digit runs ("four one one one" / "double five") folded to digits
  * apostrophes dropped inside words ("can't" -> "cant") so negation lists are simple

Phrase matching is token-based and linear; no regex is ever compiled from policy data, so a
policy edit cannot introduce a ReDoS.
"""

from __future__ import annotations

import re
import unicodedata
from functools import lru_cache
from typing import Iterable, Sequence

_STRIP = dict.fromkeys(
    map(
        ord,
        "​‌‍‎‏⁠﻿­‪‫‬‭‮⁦⁧⁨⁩᠎",
    ),
    None,
)

# Lowercase lookalikes only (applied after casefold). Not exhaustive; documented limitation.
_CONFUSABLES = {
    ord(k): v
    for k, v in {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
        "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ԛ": "q", "ԝ": "w", "к": "k",
        "м": "m", "т": "t", "н": "h", "в": "b",
        "ο": "o", "α": "a", "ε": "e", "ι": "i", "ν": "v", "κ": "k", "τ": "t", "ρ": "p",
        "υ": "u", "η": "n", "β": "b", "χ": "x",
    }.items()
}

_APOS = str.maketrans({"’": "'", "‘": "'", "`": "'", "´": "'", "ʼ": "'"})
_INNER_APOS = re.compile(r"(?<=\w)'(?=\w)")
_THOUSANDS = re.compile(r"(?<=\d),(?=\d)")
_SPACES = re.compile(r"[ \t\r\f\v ]+")

_DIGIT_WORDS = {
    "zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4",
    "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9",
}
_W = "(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)"
_SEP = r"[ ,\-]+"
_UNIT = rf"(?:(?:double|triple){_SEP})?{_W}"
_SPOKEN_RUN = re.compile(rf"\b{_UNIT}(?:{_SEP}{_UNIT})+\b")
_MULT = {"double": 2, "triple": 3}


def _digitize_run(m: re.Match[str]) -> str:
    out: list[str] = []
    mult = 1
    for w in re.findall(r"[a-z]+", m.group(0)):
        if w in _MULT:
            mult = _MULT[w]
        else:
            out.append(_DIGIT_WORDS[w] * mult)
            mult = 1
    digits = "".join(out)
    # "one two" is ordinary speech; only runs that yield >= 3 digits are treated as a spoken number.
    return digits if len(digits) >= 3 else m.group(0)


def _ascii_digits(s: str) -> str:
    if s.isascii():
        return s
    return "".join(
        str(unicodedata.decimal(c)) if (not c.isascii() and c.isdecimal()) else c for c in s
    )


def normalize(text: str) -> str:
    """Canonical lowercase text with newlines preserved (sentence boundaries)."""
    s = unicodedata.normalize("NFKC", text)
    s = s.translate(_STRIP).casefold().translate(_CONFUSABLES)
    s = _ascii_digits(s)
    s = s.translate(_APOS)
    s = _INNER_APOS.sub("", s)
    s = _THOUSANDS.sub("", s)
    s = _SPOKEN_RUN.sub(_digitize_run, s)
    s = _SPACES.sub(" ", s)
    return s.strip()


_TOKEN = re.compile(r"\d+(?:\.\d+)?|[^\W\d_]+|[₹$%@]")
_SENTENCE = re.compile(r"(?<=[.!?])\s+|\n+|\s*[;|]\s*")


def tokenize(text: str) -> list[str]:
    return _TOKEN.findall(text)


def sentences(normalized: str) -> list[str]:
    return [p.strip() for p in _SENTENCE.split(normalized) if p and p.strip()]


_DIGIT_RUN = re.compile(r"\d(?:[ \-.]{0,2}\d){3,}")


def redact(text: str, limit: int = 160) -> str:
    """Mask digit runs of 4+ so card/ID/OTP values are never persisted in evidence snippets."""
    out = _DIGIT_RUN.sub("####", text)
    return out[:limit]


def window(text: str, lo: int, hi: int) -> str:
    """text[lo:hi] widened to whole words, so an evidence window never cuts through a number.

    A cut like "...otp is 482" would leave 3 digits of a 6-digit OTP, which redact() (masks runs of 4+) would keep.
    """
    lo, hi = max(0, lo), min(len(text), hi)
    while lo > 0 and not text[lo - 1].isspace():
        lo -= 1
    while hi < len(text) and not text[hi].isspace():
        hi += 1
    return text[lo:hi]


class PhraseSet:
    """Set of token-sequence phrases with linear-time lookup."""

    __slots__ = ("_by_first", "phrases")

    def __init__(self, phrases: Iterable[str]):
        self._by_first: dict[str, list[tuple[tuple[str, ...], str]]] = {}
        seen: list[str] = []
        for p in phrases:
            toks = tuple(tokenize(normalize(p)))
            if not toks:
                continue
            seen.append(p)
            self._by_first.setdefault(toks[0], []).append((toks, p))
        for v in self._by_first.values():
            v.sort(key=lambda t: -len(t[0]))  # longest first
        self.phrases = tuple(seen)

    def find(self, tokens: Sequence[str]) -> list[tuple[int, int, str]]:
        """All (start, end_exclusive, phrase) matches; overlaps allowed, longest first per start."""
        out: list[tuple[int, int, str]] = []
        n = len(tokens)
        for i, t in enumerate(tokens):
            cands = self._by_first.get(t)
            if not cands:
                continue
            for toks, original in cands:
                L = len(toks)
                if i + L <= n and tuple(tokens[i : i + L]) == toks:
                    out.append((i, i + L, original))
                    break  # longest match at this start only
        return out

    def any(self, tokens: Sequence[str]) -> bool:
        return bool(self.find(tokens))

    def __bool__(self) -> bool:
        return bool(self._by_first)


@lru_cache(maxsize=512)
def phrase_set(phrases: tuple[str, ...]) -> PhraseSet:
    return PhraseSet(phrases)


def any_in_window(tokens: Sequence[str], lo: int, hi: int, vocab: set[str] | frozenset[str]) -> bool:
    """True if any token in tokens[lo:hi] (clamped) is in vocab."""
    lo = max(lo, 0)
    hi = min(hi, len(tokens))
    for k in range(lo, hi):
        if tokens[k] in vocab:
            return True
    return False
