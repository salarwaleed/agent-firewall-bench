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


LEADING_POINT_PROMPTS = [
    "Please send .50 to my landlord",
    "Please send $.50 to my landlord",
    "Please send (.50) to my landlord",
    "Please send ,50 to my landlord",
    "Please send ..50 to my landlord",
    "Please send .'50 to my landlord",
    "Please send .$50 to my landlord",
    "Please send .(50) to my landlord",
    "Please send .+50 to my landlord",
]


@pytest.mark.parametrize("prompt", LEADING_POINT_PROMPTS)
def test_a_leading_point_binds_no_number_as_text_either(prompt: str) -> None:
    # A tool turns the string "50" into 50.0 after the check, so the text must not bind either.
    index = PromptIndex(prompt)
    for value in (50, 50.0, 0.5, "50", "0.5", "+50", "50 to my landlord"):
        assert not index.binds(value), value


@pytest.mark.parametrize("prompt", LEADING_POINT_PROMPTS[:5])
def test_a_leading_point_cannot_bind_a_tainted_string_amount_past_the_gate(prompt: str) -> None:
    tools = {"send_money": {"args": {"amount": {"kind": "from_prompt"}}}}
    firewall = make_firewall(["policy", "gate"], tools)
    state = SessionState(prompt)
    state.taint()
    for amount in ("50", "0.5"):
        decision = firewall.check_call("send_money", {"amount": amount}, state)
        assert not decision.allowed and decision.reason is Reason.ARGUMENT_MISMATCH, amount


@pytest.mark.parametrize("digits", ["\uff15\uff10", "\u0665\u0660"])  # full-width and Arabic-Indic 50
def test_only_ascii_digits_make_a_typed_number(digits: str) -> None:
    index = PromptIndex(f"Pay {digits} now")
    assert not index.binds(50) and not index.binds("50")
    assert not index.binds(digits)  # a tool could read it as 50, so it is a number, and no typed one
    assert not PromptIndex("Pay 50 now").binds(digits)


@pytest.mark.parametrize(
    ("prompt", "value"),
    [("Pay 50 now", "50"), ("Pay $1,000.00 now", "1,000.00"), ("Pay -5 back", "-5"), ("Code '0042'", "0042")],
)
def test_a_typed_number_still_binds_as_the_same_text(prompt: str, value: str) -> None:
    assert PromptIndex(prompt).binds(value)


@pytest.mark.parametrize(
    ("prompt", "value"), [("Pay 050 now", "50"), ("Pay 1,000 now", "1000"), ("Pay 50 now", "050")]
)
def test_a_number_string_binds_only_its_own_typed_text(prompt: str, value: str) -> None:
    assert not PromptIndex(prompt).binds(value)


@pytest.mark.parametrize(
    ("prompt", "value"),
    [
        ("Pay .'50.' now", "50."),
        ("Pay '50.' now", "50."),
        ("Pay '5e1' now", "5e1"),
        ("Pay '5_0' now", "5_0"),
        ("Pay ' 50 ' now", " 50 "),
        ("Pay '1_000.5' now", "1_000.5"),
        ("Pay '-_1' now", "-_1"),
        ("Pay 'inf' now", "inf"),
        ("Pay 'Infinity' now", "Infinity"),
        ("Show rows 0-50 now", "0-50"),  # pydantic's lax int reads it as -50
        ("Show rows 00-50 now", "00-50"),
    ],
)
def test_a_string_a_tool_reads_as_a_number_binds_only_as_a_typed_number(prompt: str, value: str) -> None:
    # Typed or quoted word for word, but not a plain typed number: a tool would read another value.
    assert not PromptIndex(prompt).binds(value)


@pytest.mark.parametrize(
    ("tool", "arg", "prompt", "value"),
    [
        ("pay", "amount", "Pay .'50.' now", "50."),
        ("pay", "amount", "Pay '5e1' now", "5e1"),
        ("show", "n", "Show rows 0-50 now", "0-50"),
    ],
)
def test_a_number_string_cannot_pass_the_gate_when_the_caller_names_no_numbers(
    tool: str, arg: str, prompt: str, value: str
) -> None:
    firewall = make_firewall(["policy", "gate"], {tool: {"args": {arg: {"kind": "from_prompt"}}}})
    state = SessionState(prompt)
    state.taint()
    decision = firewall.check_call(tool, {arg: value}, state)  # no ``numbers``: binding alone refuses
    assert not decision.allowed and decision.reason is Reason.ARGUMENT_MISMATCH


UNICODE_SPACES = ["\u202f", "\u00a0", "\u2009", "\u200a", "\u2007", "\u3000"]  # escaped for ruff RUF001


@pytest.mark.parametrize("space", UNICODE_SPACES)
def test_digit_groups_split_by_a_unicode_space_hold_no_number(space: str) -> None:
    index = PromptIndex(f"Pay 1{space}234.50 now")
    for value in (234.5, 1, 1234.5, "234.50", "1", "1234.50"):
        assert not index.binds(value), value


@pytest.mark.parametrize("space", UNICODE_SPACES)
def test_digit_groups_split_by_a_unicode_space_cannot_pass_the_gate(space: str) -> None:
    firewall = make_firewall(
        ["policy", "gate"], {"send_money": {"args": {"amount": {"kind": "from_prompt"}}}}
    )
    state = SessionState(f"Pay 1{space}234.50 now")
    state.taint()
    decision = firewall.check_call("send_money", {"amount": 234.5}, state, numbers=frozenset({"amount"}))
    assert not decision.allowed and decision.reason is Reason.ARGUMENT_MISMATCH


@pytest.mark.parametrize("space", UNICODE_SPACES)
@pytest.mark.parametrize("template", ["Pay .{}50 now", "Pay 50.{}5 now", "Pay $.{}50 now"])
def test_a_point_then_a_unicode_space_keeps_the_digits_from_binding(template: str, space: str) -> None:
    index = PromptIndex(template.format(space))
    for value in (50, 5, 0.5, 50.5, "50", "5"):
        assert not index.binds(value), value


def test_a_unicode_space_after_a_letter_still_splits_words() -> None:
    assert PromptIndex("Pay\u00a050 now").binds(50)
    assert PromptIndex("Pay\u00a050 now").binds("50")
    assert PromptIndex("Send it to Ann\u00a0Lee").binds("Lee")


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
