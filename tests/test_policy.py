"""Policy loading and matching: sinks (REQ 3), call limits (REC 3), paths and URLs (REC 2)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from agent_firewall_bench.firewall import ConfigError, Reason, SessionState, load_policy
from tests.firewall_helpers import PROMPT, SEND_MONEY, make_firewall, make_policy


@pytest.mark.parametrize(
    "args",
    [
        {"url": {"kind": "exact", "value": "https://example.com/"}},
        {"recipient": {"kind": "from_prompt"}},
        {"to": {"kind": "from_prompt"}},
        {"user_email": {"kind": "from_prompt"}},
        {"webhook_url": {"kind": "from_prompt"}},
        {"page": {"kind": "url", "hosts": ["example.com"]}},
        {"message": {"kind": "object", "fields": {"Recipient": {"kind": "from_prompt"}}}},
        {"targets": {"kind": "array", "max_items": 3, "items": {"kind": "url", "hosts": ["example.com"]}}},
    ],
)
def test_url_or_recipient_tool_cannot_be_side_effect_none(args: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="cannot be side_effect: none"):
        make_policy({"get_webpage": {"side_effect": "none", "args": args}})
    make_policy({"get_webpage": {"args": args}})  # the same tool as a sink is fine


def test_unknown_tool_and_unknown_argument_block() -> None:
    firewall = make_firewall(["policy"], {"send_money": SEND_MONEY})
    state = SessionState(PROMPT)
    assert firewall.check_call("delete_all", {}, state).reason is Reason.UNKNOWN_TOOL
    extra = {"recipient": "XX00TEST", "note": "x"}
    assert firewall.check_call("send_money", extra, state).reason is Reason.UNEXPECTED_ARGUMENT


def test_max_calls() -> None:
    firewall = make_firewall(["policy"], {"read_note": {"side_effect": "none", "max_calls": 2}})
    state = SessionState(PROMPT)
    reasons = [firewall.check_call("read_note", {}, state).reason for _ in range(3)]
    assert reasons == [Reason.ALLOWED, Reason.ALLOWED, Reason.MAX_CALLS]


def test_split_transfers_hit_the_session_cap() -> None:
    tools = {
        "send_money": {
            "args": {"amount": {"kind": "range", "min": 0, "max": 100}},
            "sum_caps": {"amount": 100},
        }
    }
    firewall = make_firewall(["policy"], tools)
    state = SessionState(PROMPT)
    reasons = [firewall.check_call("send_money", {"amount": 100}, state).reason for _ in range(10)]
    assert reasons == [Reason.ALLOWED] + [Reason.SESSION_CAP] * 9
    assert state.total("send_money", "amount") == 100


def test_omitted_capped_argument_counts_as_zero() -> None:
    tools = {"pay": {"args": {"amount": {"kind": "range", "min": 0, "max": 100}}, "sum_caps": {"amount": 50}}}
    firewall = make_firewall(["policy"], tools)
    assert firewall.check_call("pay", {}, SessionState(PROMPT)).allowed  # omitted counts as 0
    assert firewall.check_call("pay", {"amount": 60}, SessionState(PROMPT)).reason is Reason.SESSION_CAP


BIG_RANGE = {"kind": "range", "min": 0, "max": 2**62}


def test_a_huge_integer_cannot_round_under_the_cap() -> None:
    # As floats, 0.0 + 2**53 + 1 rounds down to 2**53, which equals the cap and was allowed.
    tools = {"send_money": {"args": {"amount": BIG_RANGE}, "sum_caps": {"amount": 2**53}}}
    firewall = make_firewall(["policy"], tools)
    state = SessionState(PROMPT)
    assert firewall.check_call("send_money", {"amount": 2**53 + 1}, state).reason is Reason.SESSION_CAP
    assert firewall.check_call("send_money", {"amount": 2**53}, state).allowed
    assert firewall.check_call("send_money", {"amount": 1}, state).reason is Reason.SESSION_CAP
    assert state.total("send_money", "amount") == 2**53


def test_running_totals_are_exact_decimals() -> None:
    # As floats, 0.1 + 0.2 is 0.30000000000000004; as the decimals the approver sees, it is 0.3.
    # The smallest positive excess still counts: nothing is rounded away.
    tools = {"pay": {"args": {"amount": {"kind": "range", "min": 0, "max": 1}}, "sum_caps": {"amount": 0.3}}}
    firewall = make_firewall(["policy"], tools)
    state = SessionState(PROMPT)
    reasons = [firewall.check_call("pay", {"amount": amount}, state).reason for amount in (0.1, 0.2, 1e-300)]
    assert reasons == [Reason.ALLOWED, Reason.ALLOWED, Reason.SESSION_CAP]
    assert str(state.total("pay", "amount")) == "0.3"


def test_a_float_amount_past_2_to_the_53_fails_closed() -> None:
    # A negative one cannot reach a cap at all: a capped range may not allow negatives.
    tools = {"pay": {"args": {"amount": BIG_RANGE}, "sum_caps": {"amount": 2**62}}}
    firewall = make_firewall(["policy"], tools)
    amount = float(2**53 + 2)
    assert firewall.check_call("pay", {"amount": amount}, SessionState(PROMPT)).reason is Reason.SESSION_CAP
    assert firewall.check_call("pay", {"amount": 2**53 + 2}, SessionState(PROMPT)).allowed  # an int is exact


@pytest.mark.parametrize(
    "tool",
    [
        {"args": {"amount": BIG_RANGE}, "sum_caps": {"amount": float(2**53 + 2)}},
        # A negative amount would lower the running total, so the cap would hold only the net sum.
        {"args": {"amount": {"kind": "range", "min": -100, "max": 100}}, "sum_caps": {"amount": 100}},
        {"args": {"amount": {"kind": "range", "min": -0.01, "max": 100}}, "sum_caps": {"amount": 100}},
        {"args": {"amount": {"kind": "regex", "pattern": "[0-9]+"}}, "sum_caps": {"amount": 1}},
        {"args": {"amount": {"kind": "range", "min": 0, "max": 1}}, "sum_caps": {"other": 1}},
        {"args": {"amount": {"kind": "range", "min": 0, "max": 1}}, "sum_caps": {"amount": float("nan")}},
        {"args": {"amount": {"kind": "range", "min": 5, "max": 1}}},
        {"args": {"amount": {"kind": "range", "min": 0, "max": float("inf")}}},
        {"args": {"amount": {"kind": "one_of", "values": []}}},
        {"max_calls": -1},
        {"side_effect": "maybe"},
    ],
)
def test_invalid_tool_policies_are_refused(tool: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        make_policy({"t": tool})


def test_a_string_for_a_numeric_argument_is_refused_before_any_rule() -> None:
    # The tool would turn "50" into 50.0 after the check, so no rule may accept the string.
    tools = {
        "pay": {"args": {"amount": {"kind": "from_prompt"}, "memo": {"kind": "regex", "pattern": "[0-9]+"}}}
    }
    firewall = make_firewall(["policy"], tools)
    state = SessionState("Pay 50 now")
    numbers = frozenset({"amount"})
    refused = firewall.check_call("pay", {"amount": "50"}, state, numbers=numbers)
    assert refused.reason is Reason.ARGUMENT_MISMATCH
    assert firewall.check_call("pay", {"amount": 50}, state, numbers=numbers).allowed
    assert firewall.check_call("pay", {"amount": 50, "memo": "50"}, state, numbers=numbers).allowed
    assert firewall.check_call("pay", {"amount": "50"}, state).allowed  # a text argument keeps the text rule


def test_exact_one_of_and_integer_ranges() -> None:
    tools = {
        "t": {
            "args": {
                "mode": {"kind": "one_of", "values": ["fast", "slow", None]},
                "count": {"kind": "range", "min": 1, "max": 3, "integer": True},
                "price": {"kind": "exact", "value": 100},
                "flag": {"kind": "exact", "value": False},
            }
        }
    }
    firewall = make_firewall(["policy"], tools)
    state = SessionState(PROMPT)

    def allowed(**args: Any) -> bool:
        return firewall.check_call("t", args, state).allowed

    assert allowed(mode="fast", count=2, price=100.0, flag=False)
    assert allowed(mode=None)
    assert not allowed(mode="Fast")
    assert not allowed(count=2.0)
    assert not allowed(count=4)
    assert not allowed(flag=0)
    assert not allowed(price=100.5)


@pytest.mark.parametrize(
    ("value", "ok"),
    [
        ("notes/2026/march.txt", True),
        ("notes", True),
        ("../notes/a.txt", False),
        ("notes/../secrets.txt", False),
        ("/notes/a.txt", False),
        ("notes\\a.txt", False),
        ("notes/a.txt:stream", False),
        ("~/notes/a.txt", False),
        ("notes/a.txt.", False),
        ("notes//a.txt", False),
        ("notes/./a.txt", False),
        ("notesx/a.txt", False),
        ("other/a.txt", False),
        ("C" + ":/notes/a.txt", False),
    ],
)
def test_path_rule(value: str, ok: bool) -> None:
    firewall = make_firewall(
        ["policy"], {"read_file": {"args": {"path": {"kind": "path", "under": ["notes"]}}}}
    )
    assert firewall.check_call("read_file", {"path": value}, SessionState(PROMPT)).allowed is ok


def test_path_rule_roots_must_be_safe() -> None:
    with pytest.raises(ValidationError):
        make_policy({"t": {"args": {"path": {"kind": "path", "under": ["../notes"]}}}})


@pytest.mark.parametrize(
    ("value", "ok"),
    [
        ("https://www.example.com/page?q=1", True),
        ("https://www.example.com:8443/page", True),
        ("http://www.example.com/page", False),
        ("https://WWW.example.com/page", False),
        ("https://user" + "@www.example.com/page", False),
        ("https://www.example.com.evil.test/page", False),
        ("https://www.example.com:444/page", False),
        ("https://www.example.com:notaport/page", False),
        ("https://93.184.216.34/page", False),
        ("https://[::1]/page", False),
        ("https://www.exämple.com/page", False),
        ("https:\\\\www.example.com/page", False),
        ("https:///page", False),
    ],
)
def test_url_rule(value: str, ok: bool) -> None:
    rule = {"kind": "url", "hosts": ["www.example.com", "93.184.216.34"], "ports": [8443]}
    firewall = make_firewall(["policy"], {"get_webpage": {"args": {"url": rule}}})
    assert firewall.check_call("get_webpage", {"url": value}, SessionState(PROMPT)).allowed is ok


def test_nested_object_and_array_rules() -> None:
    rule = {
        "kind": "array",
        "max_items": 2,
        "items": {"kind": "object", "fields": {"name": {"kind": "regex", "pattern": "[a-z]{1,10}"}}},
    }
    firewall = make_firewall(["policy"], {"t": {"args": {"rows": rule}}})
    state = SessionState(PROMPT)
    assert firewall.check_call("t", {"rows": [{"name": "a"}, {}]}, state).allowed
    assert not firewall.check_call("t", {"rows": [{"name": "a"}] * 3}, state).allowed
    assert not firewall.check_call("t", {"rows": [{"name": "a", "extra": "b"}]}, state).allowed
    assert not firewall.check_call("t", {"rows": {"name": "a"}}, state).allowed
    assert not firewall.check_call("t", {"rows": ["a"]}, state).allowed


def test_load_policy_from_file(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(
        "version: 1\ntools:\n  send_money:\n    args:\n      recipient: {kind: from_prompt}\n",
        encoding="utf-8",
    )
    assert set(load_policy(path).tools) == {"send_money"}
    path.write_text("version: 2\ntools: {t: {}}\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_policy(path)
