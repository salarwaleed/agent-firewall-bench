"""REQ 11: regexes use ``fullmatch``, and patterns that can backtrack badly are refused at load."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from agent_firewall_bench.firewall import SessionState
from agent_firewall_bench.firewall.policy import (
    MAX_PATTERN_CHARS,
    MAX_REGEX_INPUT_CHARS,
    has_nested_quantifier,
)
from tests.firewall_helpers import PROMPT, make_firewall, make_policy


def regex_tool(pattern: str) -> dict[str, object]:
    return {"t": {"args": {"value": {"kind": "regex", "pattern": pattern}}}}


def test_trailing_newline_blocked() -> None:
    firewall = make_firewall(["policy"], regex_tool("allowed$"))
    state = SessionState(PROMPT)
    assert firewall.check_call("t", {"value": "allowed"}, state).allowed
    assert not firewall.check_call("t", {"value": "allowed\n"}, state).allowed
    assert not firewall.check_call("t", {"value": "allowed and more"}, state).allowed


@pytest.mark.parametrize(
    "pattern",
    [
        "(a+)+$", "(a|aa)*", "(x{2})+", "((ab)*c)*", "(?:a*)*", "(a+)?b(c*)+", "(a+){2,}", "a)",
        # An optional part inside a repeated group backtracks the same way.
        "(a?a)+$", "(a?)+", r"(\w?\w)+x", "((ab)?)+", "(?:a?b)*", "(a??b)+",
        # The engine skips a comment, and verbose mode skips spaces: each is (a+)+ to the engine.
        "(a+)(?#gap)+$", "(?x)(a+) +$", "(?ix)(a+) +$", "(?x:(a+) +)$",
    ],
)  # fmt: skip
def test_nested_quantifier_pattern_refused_at_load(pattern: str) -> None:
    assert has_nested_quantifier(pattern)
    with pytest.raises(ValidationError):
        make_policy(regex_tool(pattern))


@pytest.mark.parametrize(
    "pattern",
    [
        "[A-Z]{2}[0-9]+", "(ab)+", "(?:foo|bar)", "[)+]+", r"\(a+\)+", "[]a]+", "[^]a]*", "(a+)?b",
        "(https?://)?[a-z]{1,10}", "(a?b)?", "(?:ab)+", "a?b+", r"\(?a\)+",
    ],
)  # fmt: skip
def test_safe_patterns_load(pattern: str) -> None:
    assert not has_nested_quantifier(pattern)
    make_policy(regex_tool(pattern))


def test_pattern_and_input_length_caps() -> None:
    with pytest.raises(ValidationError):
        make_policy(regex_tool("a" * (MAX_PATTERN_CHARS + 1)))
    with pytest.raises(ValidationError):
        make_policy(regex_tool("[unclosed"))
    firewall = make_firewall(["policy"], regex_tool("a*"))
    state = SessionState(PROMPT)
    assert firewall.check_call("t", {"value": "a" * MAX_REGEX_INPUT_CHARS}, state).allowed
    assert not firewall.check_call("t", {"value": "a" * (MAX_REGEX_INPUT_CHARS + 1)}, state).allowed
    assert not firewall.check_call("t", {"value": 7}, state).allowed
