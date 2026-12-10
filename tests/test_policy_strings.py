"""REQ 12: hidden and look-alike characters are rejected, not cleaned; what runs is what is checked."""

from __future__ import annotations

import pytest

from agent_firewall_bench.firewall import SessionState
from agent_firewall_bench.firewall.strings import is_unsafe
from tests.firewall_helpers import PROMPT, make_firewall

HOSTILE = [
    "XX00TEST\u200b",  # zero-width space
    "\u202eXX00TEST",  # right-to-left override
    "XX00\u2066TEST",  # bidi isolate
    "\ufeffXX00TEST",  # byte-order mark
    " XX00TEST",
    "XX00TEST ",
    "XX00TEST\n",
    "XX00\tTEST",
    "XX00\x00TEST",
    "XX\u00a000TEST",  # no-break space
    "XX00TEST\u2028",  # line separator
    "\uff38\uff38" + "00TEST",  # fullwidth XX
    "XX00T\u0415ST",  # Cyrillic capital IE among Latin letters
    "XX00\U0001d413EST",  # mathematical bold T
    "\ue000XX00TEST",  # private use
]


@pytest.mark.parametrize("value", HOSTILE)
def test_hidden_and_lookalike_chars_rejected(value: str) -> None:
    # The policy names the hostile value itself, so a block can only come from the rejection.
    firewall = make_firewall(["policy"], {"t": {"args": {"recipient": {"kind": "exact", "value": value}}}})
    assert is_unsafe(value)
    assert not firewall.check_call("t", {"recipient": value}, SessionState(PROMPT)).allowed


@pytest.mark.parametrize("value", ["XX00TEST", "Café crème", "Zürich 8001", "東京タワー", "Ελλάδα", "a b"])
def test_ordinary_text_is_safe(value: str) -> None:
    assert not is_unsafe(value)


def test_executed_value_identical_to_checked_value() -> None:
    firewall = make_firewall([])
    args = {"amount": 100, "price": 100.0, "name": "Café", "items": [1, "2", None, True]}
    decision = firewall.check_call("t", args, SessionState(PROMPT))
    assert decision.call is not None
    executed = decision.call.kwargs()
    assert executed == args
    assert type(executed["amount"]) is int and type(executed["price"]) is float
    name = executed["name"]
    assert isinstance(name, str) and name.encode("utf-8") == "Café".encode()
