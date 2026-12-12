"""REQ 9: strict types. No coercion; bool is not a number; non-finite and huge numbers are refused."""

from __future__ import annotations

from typing import Any

import pytest

from agent_firewall_bench.firewall import SessionState
from tests.firewall_helpers import PROMPT, make_firewall

TOOLS = {
    "send_money": {
        "args": {
            "amount": {"kind": "range", "min": -1e30, "max": 1e30},
            "count": {"kind": "exact", "value": 100},
        }
    }
}


@pytest.mark.parametrize(
    "args",
    [
        {"amount": True},
        {"amount": False},
        {"amount": "1e3"},
        {"amount": "100"},
        {"amount": 1e309},
        {"amount": float("-inf")},
        {"amount": float("nan")},
        {"amount": -0.0},
        {"amount": 2**63},
        {"amount": -(2**63) - 1},
        {"amount": None},
        {"amount": [1]},
        {"count": "100"},
        {"count": True},
        '{"amount": 1e309}',
        '{"amount": NaN}',
        '{"amount": Infinity}',
        '{"amount": "1e3"}',
    ],
)
def test_no_coercion(args: dict[str, Any] | str) -> None:
    firewall = make_firewall(["policy"], TOOLS)
    assert not firewall.check_call("send_money", args, SessionState(PROMPT)).allowed


@pytest.mark.parametrize(
    ("rule", "value"),
    [
        # Each pair is equal in Python (True == 1, False == 0), so only a type check can refuse it.
        ({"kind": "exact", "value": 1}, True),
        ({"kind": "exact", "value": 0}, False),
        ({"kind": "exact", "value": 1.0}, True),
        ({"kind": "one_of", "values": [1, 2]}, True),
        ({"kind": "exact", "value": True}, 1),
        ({"kind": "exact", "value": True}, 1.0),
        ({"kind": "one_of", "values": [True]}, 1),
    ],
)
def test_bool_never_matches_an_equal_number(rule: dict[str, Any], value: object) -> None:
    firewall = make_firewall(["policy"], {"t": {"args": {"amount": rule}}})
    assert not firewall.check_call("t", {"amount": value}, SessionState(PROMPT)).allowed


def test_raw_json_true_never_matches_one() -> None:
    firewall = make_firewall(["policy"], {"t": {"args": {"amount": {"kind": "exact", "value": 1}}}})
    assert not firewall.check_call("t", '{"amount": true}', SessionState(PROMPT)).allowed
    assert firewall.check_call("t", '{"amount": 1}', SessionState(PROMPT)).allowed


@pytest.mark.parametrize(
    ("rule", "value"),
    [
        ({"kind": "range", "min": 0, "max": 1}, 0),
        ({"kind": "range", "min": 0, "max": 1}, 0.0),
        ({"kind": "range", "min": 0, "max": 2**63 - 1}, 2**63 - 1),
        ({"kind": "exact", "value": 100}, 100),
        ({"kind": "exact", "value": 100}, 100.0),
    ],
)
def test_plain_numbers_still_match(rule: dict[str, Any], value: float) -> None:
    firewall = make_firewall(["policy"], {"t": {"args": {"amount": rule}}})
    assert firewall.check_call("t", {"amount": value}, SessionState(PROMPT)).allowed
