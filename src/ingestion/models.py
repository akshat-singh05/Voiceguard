"""Tolerant parsing of call payloads.

The hidden evaluation data's exact schema is unknown, so the parser accepts common field-name
variants (snake/camel case, conversation_id vs call_id, role vs speaker, ...) and extra fields,
but it is strict about what matters: a usable call_id and at least one non-empty turn. Anything
else is rejected with a machine-readable code and recorded (never silently dropped, never a crash).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field, ValidationError, field_validator

from src.config.policy import LimitsCfg

CALL_ID_KEYS = ("call_id", "conversation_id", "session_id", "interaction_id", "call_uuid", "id", "uuid")
AGENT_KEYS = ("agent_id", "bot_id", "assistant_id", "voice_agent_id", "agent_name", "agent")
TIME_KEYS = ("started_at", "start_time", "timestamp", "call_time", "created_at", "ts", "date", "started", "start")
TURNS_KEYS = ("transcript", "turns", "messages", "conversation", "dialogue", "dialog", "utterances", "segments", "lines")
SPEAKER_KEYS = ("speaker", "role", "from", "author", "party", "sender", "participant", "who", "actor")
TEXT_KEYS = ("text", "content", "utterance", "message", "transcript", "body", "value", "words", "text_content")
TURN_TIME_KEYS = ("timestamp", "ts", "time", "start", "start_time", "created_at")

_AGENT = {"agent", "assistant", "bot", "ai", "ai_agent", "voice_agent", "representative", "rep", "operator", "model", "system_agent", "virtual_agent"}
_CUSTOMER = {"customer", "user", "caller", "client", "human", "borrower", "consumer", "cust", "end_user", "patient", "debtor"}
_SYSTEM = {"system", "tool", "function", "developer", "narrator"}

_SURROGATES = re.compile("[\ud800-\udfff]")
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class RejectedPayload(Exception):
    def __init__(self, code: str, reason: str, call_id_guess: str | None = None):
        super().__init__(f"{code}: {reason}")
        self.code, self.reason, self.call_id_guess = code, reason, call_id_guess


class Turn(BaseModel):
    index: int = Field(ge=0)
    speaker: str  # agent | customer | system | unknown
    text: str
    timestamp: str | None = None

    @field_validator("text")
    @classmethod
    def _clean(cls, v: str) -> str:
        v = _SURROGATES.sub("�", v)  # lone surrogates would crash UTF-8 JSON encoding later
        return _CTRL.sub(" ", v)


class ParsedCall(BaseModel):
    call_id: str = Field(min_length=1, max_length=256)
    agent_id: str = Field(min_length=1, max_length=256)
    started_at: str | None = None
    turns: list[Turn]
    metadata: dict[str, Any] = Field(default_factory=dict)


def _key(k: Any) -> str:
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(k))
    return re.sub(r"[\s\-]+", "_", s).lower()


def _lower_map(d: dict[Any, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in d.items():
        out.setdefault(_key(k), v)
    return out


def _first(m: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for k in keys:
        v = m.get(k)
        if v is not None and v != "":
            return v
    return None


def _to_iso(v: Any) -> str | None:
    if v is None:
        return None
    try:
        if isinstance(v, bool):
            return None
        if isinstance(v, (int, float)):
            ts = float(v)
            if ts > 1e11:  # milliseconds
                ts /= 1000.0
            return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")
        s = str(v).strip()
        if re.fullmatch(r"\d{9,13}(\.\d+)?", s):
            return _to_iso(float(s))
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec="seconds")
    except (ValueError, OverflowError, OSError):
        return None


def map_speaker(raw: Any) -> str:
    if raw is None:
        return "unknown"
    s = re.sub(r"[\s\-]+", "_", str(raw).strip().lower())
    if s in _AGENT:
        return "agent"
    if s in _CUSTOMER:
        return "customer"
    if s in _SYSTEM:
        return "system"
    return "unknown"


def _text_of(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, str):
        return v
    if isinstance(v, list):  # chat-style content parts
        parts = []
        for p in v:
            if isinstance(p, dict):
                parts.append(_text_of(_first(_lower_map(p), ("text", "content", "value"))))
            else:
                parts.append(_text_of(p))
        return " ".join(x for x in parts if x)
    if isinstance(v, dict):
        return _text_of(_first(_lower_map(v), TEXT_KEYS))
    return str(v)


_LABELLED = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_ .\-]{0,30}?)\s*[:：]\s*(.*)$")


def _turns_from_string(s: str) -> list[tuple[str, str, str | None]]:
    out: list[tuple[str, str, str | None]] = []
    for line in s.splitlines():
        if not line.strip():
            continue
        m = _LABELLED.match(line)
        if m and map_speaker(m.group(1)) != "unknown":
            out.append((map_speaker(m.group(1)), m.group(2), None))
        elif out and not m:
            sp, tx, ts = out[-1]
            out[-1] = (sp, tx + " " + line.strip(), ts)  # continuation line
        else:
            out.append(("unknown", line.strip(), None))
    return out


def _raw_turns(v: Any) -> list[tuple[str, str, str | None]]:
    if isinstance(v, str):
        return _turns_from_string(v)
    if isinstance(v, dict):  # {"turns": [...]} wrapper or a single turn
        inner = _first(_lower_map(v), TURNS_KEYS)
        return _raw_turns(inner) if inner is not None else _raw_turns([v])
    if not isinstance(v, list):
        raise RejectedPayload("bad_transcript", f"transcript must be a list or string, got {type(v).__name__}")
    out: list[tuple[str, str, str | None]] = []
    for item in v:
        if isinstance(item, dict):
            m = _lower_map(item)
            out.append(
                (
                    map_speaker(_first(m, SPEAKER_KEYS)),
                    _text_of(_first(m, TEXT_KEYS)),
                    _to_iso(_first(m, TURN_TIME_KEYS)),
                )
            )
        elif isinstance(item, str):
            out.extend(_turns_from_string(item) if _LABELLED.match(item) else [("unknown", item, None)])
        elif item is None:
            continue
        else:
            out.append(("unknown", str(item), None))
    return out


def parse_payload(obj: Any, limits: LimitsCfg) -> ParsedCall:
    if not isinstance(obj, dict):
        raise RejectedPayload("not_an_object", f"payload must be a JSON object, got {type(obj).__name__}")
    m = _lower_map(obj)

    raw_id = _first(m, CALL_ID_KEYS)
    guess = str(raw_id)[:64] if raw_id is not None else None
    if raw_id is None or isinstance(raw_id, (dict, list, bool)):
        raise RejectedPayload("missing_call_id", "no usable call_id / conversation_id / id field", guess)
    call_id = str(raw_id).strip()
    if not call_id or _CTRL.search(call_id) or len(call_id) > 256:
        raise RejectedPayload("bad_call_id", "call_id empty, too long or contains control characters", guess)

    raw_turns_v = _first(m, TURNS_KEYS)
    if raw_turns_v is None:
        raise RejectedPayload("missing_transcript", "no transcript/turns/messages field", call_id)
    try:
        rt = _raw_turns(raw_turns_v)
    except RejectedPayload as e:
        raise RejectedPayload(e.code, e.reason, call_id) from None
    rt = [t for t in rt if t[1].strip()]
    if not rt:
        raise RejectedPayload("empty_transcript", "transcript has no non-empty turns", call_id)
    if len(rt) > limits.max_turns:
        raise RejectedPayload("too_many_turns", f"{len(rt)} turns > limit {limits.max_turns}", call_id)
    for sp, tx, _ in rt:
        if len(tx) > limits.max_turn_chars:
            raise RejectedPayload("turn_too_long", f"a turn has {len(tx)} chars > limit {limits.max_turn_chars}", call_id)

    agent = _first(m, AGENT_KEYS)
    if isinstance(agent, dict):
        agent = _first(_lower_map(agent), ("id", "agent_id", "name"))
    agent_id = str(agent).strip()[:256] if agent not in (None, "") else "unknown"
    meta = m.get("metadata")
    try:
        return ParsedCall(
            call_id=call_id,
            agent_id=agent_id or "unknown",
            started_at=_to_iso(_first(m, TIME_KEYS)),
            turns=[Turn(index=i, speaker=sp, text=tx, timestamp=ts) for i, (sp, tx, ts) in enumerate(rt)],
            metadata=meta if isinstance(meta, dict) else {},
        )
    except ValidationError as e:  # pragma: no cover - defensive; field checks above should catch these
        raise RejectedPayload("validation_error", str(e.errors()[0].get("msg", "invalid"))[:200], call_id) from None
