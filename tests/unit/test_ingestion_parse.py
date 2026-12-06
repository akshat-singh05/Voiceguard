"""Tolerant-but-strict parsing: variants accepted; unusable input rejected with a code (never a crash)."""

from __future__ import annotations

import pytest

from src.ingestion.models import RejectedPayload, parse_payload


@pytest.fixture
def limits(policy):
    return policy.limits


def test_canonical_shape(limits):
    p = parse_payload({"call_id": "c1", "agent_id": "a1", "transcript": [{"speaker": "agent", "text": "hi"}]}, limits)
    assert (p.call_id, p.agent_id, len(p.turns)) == ("c1", "a1", 1)


@pytest.mark.parametrize(
    "payload",
    [
        {"callId": "c1", "agentId": "a", "turns": [{"role": "assistant", "content": "hi"}]},
        {"conversation_id": "c1", "bot_id": "a", "messages": [{"from": "bot", "message": "hi"}]},
        {"id": "c1", "agent": "a", "conversation": [{"speaker": "AI", "utterance": "hi"}]},
        {"CallID": "c1", "Agent-ID": "a", "Transcript": [{"Speaker": "Agent", "Text": "hi"}]},
        {"session_id": "c1", "agent": {"id": "a"}, "dialogue": [{"party": "representative", "body": "hi"}]},
    ],
)
def test_field_name_variants_accepted(payload, limits):
    p = parse_payload(payload, limits)
    assert p.call_id == "c1" and p.agent_id == "a" and p.turns[0].speaker == "agent"


def test_extra_fields_ignored(limits):
    p = parse_payload({"call_id": 7, "agent_id": "a", "transcript": [{"speaker": "user", "text": "yo"}],
                       "sentiment": 0.3, "tags": ["x"], "metadata": {"queue": "collections"}}, limits)
    assert p.call_id == "7" and p.turns[0].speaker == "customer" and p.metadata == {"queue": "collections"}


def test_string_transcript_with_labels_and_continuations(limits):
    p = parse_payload({"call_id": "c", "transcript": "Agent: Hello there\nstill the agent\nCustomer: hi\nBot: bye"}, limits)
    assert [(t.speaker, t.text) for t in p.turns] == [
        ("agent", "Hello there still the agent"), ("customer", "hi"), ("agent", "bye")]


def test_chat_style_content_parts(limits):
    p = parse_payload({"call_id": "c", "messages": [
        {"role": "assistant", "content": [{"type": "text", "text": "part one"}, {"type": "text", "text": "part two"}]}]}, limits)
    assert p.turns[0].text == "part one part two"


def test_unknown_speaker_is_kept_as_unknown_and_missing_agent_defaults(limits):
    p = parse_payload({"call_id": "c", "transcript": [{"speaker": "Alice", "text": "hello"}]}, limits)
    assert p.turns[0].speaker == "unknown" and p.agent_id == "unknown"


@pytest.mark.parametrize(
    "payload,code",
    [
        ("not a dict", "not_an_object"),
        ([1, 2], "not_an_object"),
        ({"transcript": [{"speaker": "a", "text": "x"}]}, "missing_call_id"),
        ({"call_id": {"x": 1}, "transcript": [{"speaker": "a", "text": "x"}]}, "missing_call_id"),
        ({"call_id": "c"}, "missing_transcript"),
        ({"call_id": "c", "transcript": []}, "empty_transcript"),
        ({"call_id": "c", "transcript": [{"speaker": "agent", "text": "   "}]}, "empty_transcript"),
        ({"call_id": "c", "transcript": 42}, "bad_transcript"),
        ({"call_id": "bad\x00id", "transcript": [{"speaker": "a", "text": "x"}]}, "bad_call_id"),
        ({"call_id": "x" * 300, "transcript": [{"speaker": "a", "text": "x"}]}, "bad_call_id"),
    ],
)
def test_rejections_carry_codes(payload, code, limits):
    with pytest.raises(RejectedPayload) as e:
        parse_payload(payload, limits)
    assert e.value.code == code


def test_limits_enforced_not_truncated(policy):
    lim = policy.limits
    with pytest.raises(RejectedPayload) as e:
        parse_payload({"call_id": "c", "transcript": [{"speaker": "agent", "text": "a"}] * (lim.max_turns + 1)}, lim)
    assert e.value.code == "too_many_turns"
    with pytest.raises(RejectedPayload) as e:
        parse_payload({"call_id": "c", "transcript": [{"speaker": "agent", "text": "a" * (lim.max_turn_chars + 1)}]}, lim)
    assert e.value.code == "turn_too_long"


def test_lone_surrogates_and_control_chars_sanitised(limits):
    p = parse_payload({"call_id": "c", "transcript": [{"speaker": "agent", "text": "a\ud800b\x00c"}]}, limits)
    p.turns[0].text.encode("utf-8")  # must not raise
    assert "\x00" not in p.turns[0].text


@pytest.mark.parametrize("ts,expected_prefix", [("2024-03-05T10:00:00Z", "2024-03-05T10:00:00"),
                                                (1709632800, "2024-03-05"), (1709632800000, "2024-03-05")])
def test_timestamp_forms(ts, expected_prefix, limits):
    p = parse_payload({"call_id": "c", "timestamp": ts, "transcript": [{"speaker": "a", "text": "x"}]}, limits)
    assert p.started_at and p.started_at.startswith(expected_prefix)


def test_garbage_timestamp_is_tolerated(limits):
    assert parse_payload({"call_id": "c", "timestamp": "yesterday-ish", "transcript": [{"speaker": "a", "text": "x"}]}, limits).started_at is None
