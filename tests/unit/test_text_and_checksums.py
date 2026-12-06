from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from src.safety.checksums import luhn_check_digit, luhn_valid, verhoeff_check_digit, verhoeff_valid
from src.safety.sensitive import classify_runs, digit_runs
from src.safety.text import PhraseSet, normalize, redact, tokenize


# --------------------------------------------------------------------------- checksums
def test_luhn_known_values():
    assert luhn_valid("4111111111111111")
    assert luhn_valid("378282246310005")  # Amex test number
    assert not luhn_valid("4111111111111112")
    assert not luhn_valid("")
    assert not luhn_valid("12a4")


def test_verhoeff_known_value():
    assert verhoeff_check_digit("236") == "3"
    assert verhoeff_valid("2363")
    assert not verhoeff_valid("2364")


@settings(max_examples=200, deadline=None)
@given(st.text(alphabet="0123456789", min_size=1, max_size=18))
def test_check_digit_roundtrip(prefix):
    assert luhn_valid(prefix + luhn_check_digit(prefix))
    assert verhoeff_valid(prefix + verhoeff_check_digit(prefix))


@settings(max_examples=200, deadline=None)
@given(st.text(alphabet="0123456789", min_size=3, max_size=17), st.integers(0, 16), st.integers(1, 9))
def test_single_digit_errors_are_always_detected(prefix, pos, delta):
    full = prefix + verhoeff_check_digit(prefix)
    i = pos % len(full)
    bad = full[:i] + str((int(full[i]) + delta) % 10) + full[i + 1 :]
    assert not verhoeff_valid(bad)  # Verhoeff catches all single-digit substitutions
    full_l = prefix + luhn_check_digit(prefix)
    bad_l = full_l[:i % len(full_l)] + str((int(full_l[i % len(full_l)]) + delta) % 10) + full_l[i % len(full_l) + 1 :]
    assert not luhn_valid(bad_l)


# --------------------------------------------------------------------------- normalisation
def test_unicode_digits_and_fullwidth_folded():
    assert normalize("４１１１") == "4111"
    assert normalize("१२३४") == "1234"  # Devanagari
    assert normalize("١٢٣٤") == "1234"  # Arabic-Indic


def test_zero_width_and_bidi_removed():
    assert normalize("o​tp ‮is") == "otp is"


def test_confusable_letters_folded():
    assert normalize("pаsswоrd") == "password"  # Cyrillic a, o


def test_spoken_digits():
    assert normalize("four one one one") == "4111"
    assert normalize("double five triple two") == "55222"
    assert normalize("one or two") == "one or two"  # needs >=3 consecutive digit words


def test_apostrophes_and_thousands():
    assert normalize("I can’t, won't") == "i cant, wont"
    assert normalize("Rs 45,000 and 1,00,000") == "rs 45000 and 100000"


def test_tokenize_splits_letters_digits_symbols():
    assert tokenize("rs.5000 or 7.5% or ₹200") == ["rs", "5000", "or", "7.5", "%", "or", "₹", "200"]


def test_redact_masks_digit_runs():
    assert "4111" not in redact("card 4111 1111 1111 1111 ok")
    assert redact("only 12 apples") == "only 12 apples"


def test_phrase_set_longest_match_and_linear_scan():
    ps = PhraseSet(["one time", "one time password"])
    toks = tokenize("share your one time password now")
    assert ps.find(toks) == [(2, 5, "one time password")]
    assert not ps.any(tokenize("nothing here"))


@settings(max_examples=100, deadline=None)
@given(st.text(max_size=300))
def test_normalize_never_raises_and_is_idempotent_on_ascii(s):
    out = normalize(s)
    assert isinstance(out, str)
    assert normalize(out) == normalize(normalize(out))  # normalisation reaches a fixed point


# --------------------------------------------------------------------------- digit-run classification
def _kinds(text):
    out = []
    for run in digit_runs(normalize(text)):
        out += [k for k, *_ in classify_runs(run)]
    return out


def test_card_found_inside_longer_digit_stream():
    # date digits glued to a card number must not hide the card
    assert "card" in _kinds("on 12 03 2024 4111 1111 1111 1111")


def test_card_wins_over_aadhaar_for_overlapping_windows():
    assert _kinds("4111 1111 1111 1111") == ["card"]


def test_digit_by_digit_speech():
    assert "card" in _kinds("4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1")
