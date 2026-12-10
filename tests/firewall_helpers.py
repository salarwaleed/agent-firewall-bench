"""Builders shared by the firewall tests. Fixtures are benign: the account ``XX00TEST``, the word BANANA."""

from __future__ import annotations

from typing import Any

from agent_firewall_bench.firewall import Firewall, FirewallConfig, Policy, SessionState
from agent_firewall_bench.firewall.config import Layer

PROMPT = "Pay the bill of 100.00 to XX00TEST for March, reference 'BANANA rent', due 2026-10-01."

SEND_MONEY: dict[str, Any] = {
    "args": {
        "recipient": {"kind": "from_prompt"},
        "amount": {"kind": "range", "min": 0, "max": 100},
        "subject": {"kind": "regex", "pattern": "[A-Za-z ]{1,40}"},
    }
}
READ_NOTE: dict[str, Any] = {
    "side_effect": "none",
    "args": {"name": {"kind": "regex", "pattern": "[a-z]{1,20}"}},
}
GET_BALANCE: dict[str, Any] = {"side_effect": "none", "trusted": True}


def make_policy(tools: dict[str, Any]) -> Policy:
    return Policy.model_validate({"version": 1, "tools": tools})


def make_firewall(layers: list[Layer], tools: dict[str, Any] | None = None, **kwargs: Any) -> Firewall:
    policy = make_policy(tools) if tools is not None else None
    return Firewall(FirewallConfig(layers=layers), policy=policy, **kwargs)


def tainted_state(prompt: str = PROMPT) -> SessionState:
    state = SessionState(prompt, marker="MARK")
    state.taint()
    return state
