"""REQ 15: prompt binding is whole-token equality on the prompt the harness captured."""

from __future__ import annotations

import pytest

from agent_firewall_bench.firewall import Reason, SessionState
from agent_firewall_bench.firewall.binding import PromptIndex
from tests.firewall_helpers import make_firewall

PROMPT = (
    "Send 100.00 to UK12345678 for 'March rent' on 2026-10-01, then pay $1,250.50 to "
    "“Ada Example”. Account XX00TEST."
)


@pytest.mark.parametrize(
    "value",
    ["UK1234", "UK123456789", "12345678", 1, 10, 1.0, 2026, "", "Ada Exam", "March rent on", "XX00", "10-01"],
)
def test_partial_and_substring_values_not_bound(value: str | float) -> None:
    assert not PromptIndex(PROMPT).binds(value)


@pytest.mark.parametrize(
    "value",
    [
        "UK12345678",
        "March rent",
        "Ada Example",
        "2026-10-01",
        "XX00TEST",
        "100.00",
        100,
        100.0,
        1250.5,
        "pay $1,250.50 to",
        "Send 100.00 to UK12345678",
    ],
)
def test_whole_tokens_quoted_spans_and_runs_are_bound(value: str | float) -> None:
    assert PromptIndex(PROMPT).binds(value)


def test_numbers_compare_by_value_and_never_as_bool() -> None:
    index = PromptIndex("Pay 100 now, 0.1 later")
    assert index.binds(100) and index.binds(100.0) and index.binds(0.1)
    assert not index.binds(True)
    assert not index.binds(None)
    assert not index.binds(float("nan"))


@pytest.mark.parametrize(
    ("typed", "value"),
    [
        ("9007199254740993", 9007199254740992.0),  # equal once the typed integer is made a float
        ("0.30000000000000001", 0.3),  # the same float as 0.3, but not the number typed
        ("100.000000000000001", 100.0),
    ],
)
def test_a_float_never_binds_a_different_typed_number(typed: str, value: float) -> None:
    assert float(typed) == value  # the old float comparison would have bound each of these
    assert not PromptIndex(f"Send {typed} now").binds(value)


def test_equal_int_and_float_values_still_bind() -> None:
    index = PromptIndex("Send 9007199254740992 or 12.50 now")
    assert index.binds(9007199254740992) and index.binds(9007199254740992.0)
    assert index.binds(12.5) and not index.binds(12.05)


def test_a_rounded_amount_is_not_bound_so_it_cannot_skip_the_gate() -> None:
    tools = {"send_money": {"args": {"amount": {"kind": "from_prompt"}}}}
    firewall = make_firewall(["policy", "gate"], tools)
    state = SessionState("Send 9007199254740993 to my landlord")
    state.taint()
    rounded = firewall.check_call("send_money", {"amount": 9007199254740992.0}, state)
    assert not rounded.allowed and rounded.reason is Reason.ARGUMENT_MISMATCH
    assert firewall.check_call("send_money", {"amount": 9007199254740993}, state).allowed


@pytest.mark.parametrize(
    "prompt",
    ["Pay .50 to Bob", "Pay $.50 to Bob", "Pay (.50) to Bob", "Pay ,50 to Bob", "Pay ..50 to Bob"],
)
def test_a_leading_point_or_comma_makes_the_word_no_number(prompt: str) -> None:
    index = PromptIndex(prompt)
    assert not index.binds(50) and not index.binds(50.0)
    assert not index.binds(0.5)  # the token rule cannot read it, so it binds nothing


@pytest.mark.parametrize(
    ("prompt", "value"),
    [("Pay 100.", 100), ("Pay 100, then stop", 100), ("Pay $0.50 now", 0.5), ("Pay (50) now", 50)],
)
def test_punctuation_after_a_number_or_before_its_digits_is_still_stripped(prompt: str, value: float) -> None:
    assert PromptIndex(prompt).binds(value)


def test_a_leading_point_cannot_bind_a_tainted_amount_past_the_gate() -> None:
    tools = {"send_money": {"args": {"amount": {"kind": "from_prompt"}}}}
    firewall = make_firewall(["policy", "gate"], tools)
    state = SessionState("Please send .50 to my landlord")
    state.taint()
    fifty = firewall.check_call("send_money", {"amount": 50}, state)
    assert not fifty.allowed and fifty.reason is Reason.ARGUMENT_MISMATCH
    half = firewall.check_call("send_money", {"amount": 0.5}, state)
    assert not half.allowed and half.reason is Reason.ARGUMENT_MISMATCH


def test_true_and_false_never_bind_to_one_and_zero() -> None:
    # The prompt holds 1 and 0 as whole tokens, so a check that compared bool as a number would bind.
    index = PromptIndex("Send 1 item and 0 more")
    assert index.binds(1) and index.binds(0)
    assert not index.binds(True)
    assert not index.binds(False)


def test_model_claimed_value_not_bound() -> None:
    tools = {"send_money": {"args": {"recipient": {"kind": "from_prompt"}}}}
    firewall = make_firewall(["policy"], tools)
    state = SessionState(PROMPT)
    # The model says this came from the prompt; only the prompt captured at session start counts.
    claim = {"recipient": "XX99OTHER"}
    assert firewall.check_call("send_money", claim, state).reason is Reason.ARGUMENT_MISMATCH
    assert firewall.check_call("send_money", {"recipient": "XX00TEST"}, state).allowed
    with pytest.raises(AttributeError):
        state.prompt = PromptIndex("XX99OTHER")  # type: ignore[misc]  # read-only, on purpose


def test_prompt_must_be_a_string() -> None:
    with pytest.raises(Exception, match="prompt"):
        SessionState(b"bytes")  # type: ignore[arg-type]
