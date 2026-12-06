"""Turn -> normalised, sentence-split, tokenised form that all detectors share (computed once)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Sequence

from src.safety.text import normalize, sentences, tokenize


@dataclass(frozen=True)
class Sent:
    text: str
    tokens: tuple[str, ...]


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


def prepare_turns(turns: Iterable[Any]) -> list[PTurn]:
    out: list[PTurn] = []
    for t in turns:
        norm = normalize(t.text)
        sents = tuple(Sent(s, tuple(tokenize(s))) for s in sentences(norm))
        out.append(PTurn(index=t.index, speaker=t.speaker, text=norm, sents=sents))
    return out


def any_in(tokens: Sequence[str], lo: int, hi: int, vocab: frozenset[str] | set[str]) -> bool:
    """True if any token in tokens[lo:hi] (clamped to the sentence) is in vocab."""
    lo = max(0, lo)
    hi = min(len(tokens), hi)
    return any(tokens[k] in vocab for k in range(lo, hi))


has_negation = any_in  # alias: reads better where the vocab is a negation list
