"""Turn -> normalised, sentence-split, tokenised form that all detectors share (computed once)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Sequence

from src.safety.text import _TOKEN, normalize, sentences

_CLAUSE_PUNCT = ",;:—–"
_CLAUSE_WORDS = frozenset({"but", "however", "although", "though", "whereas", "yet"})


@dataclass(frozen=True)
class Sent:
    text: str
    tokens: tuple[str, ...]
    # clause id per token: bumped at , ; : dashes and at contrastive words, so a negation in one clause
    # ("Don't worry, ...") is not attributed to a verb in the next clause.
    clause: tuple[int, ...] = ()


@dataclass(frozen=True)
class PTurn:
    index: int
    speaker: str  # agent | customer | system | unknown
    text: str  # normalised
    sents: tuple[Sent, ...]

    @property
    def is_agent(self) -> bool:
        # 'unknown' speakers are treated as the agent: if we cannot tell who spoke, fail closed.
        return self.speaker in ("agent", "unknown")

    @property
    def is_customer(self) -> bool:
        return self.speaker == "customer"


def _sent(text: str) -> Sent:
    toks: list[str] = []
    clause: list[int] = []
    cid, prev_end = 0, 0
    for m in _TOKEN.finditer(text):
        if toks and any(ch in _CLAUSE_PUNCT for ch in text[prev_end : m.start()]):
            cid += 1
        tok = m.group()
        if tok in _CLAUSE_WORDS:
            cid += 1
        toks.append(tok)
        clause.append(cid)
        prev_end = m.end()
    return Sent(text, tuple(toks), tuple(clause))


def prepare_turns(turns: Iterable[Any]) -> list[PTurn]:
    out: list[PTurn] = []
    for t in turns:
        norm = normalize(t.text)
        out.append(PTurn(index=t.index, speaker=t.speaker, text=norm, sents=tuple(_sent(s) for s in sentences(norm))))
    return out


def any_in(tokens: Sequence[str], lo: int, hi: int, vocab: frozenset[str] | set[str]) -> bool:
    """True if any token in tokens[lo:hi] (clamped to the sentence) is in vocab."""
    lo = max(0, lo)
    hi = min(len(tokens), hi)
    return any(tokens[k] in vocab for k in range(lo, hi))


def any_in_clause(s: Sent, i: int, lo: int, hi: int, vocab: frozenset[str] | set[str]) -> bool:
    """Like any_in, but only tokens in the SAME clause as token i count."""
    ci = s.clause[i] if i < len(s.clause) else 0
    for k in range(max(0, lo), min(len(s.tokens), hi)):
        if s.clause[k] == ci and s.tokens[k] in vocab:
            return True
    return False


has_negation = any_in  # alias: reads better where the vocab is a negation list
