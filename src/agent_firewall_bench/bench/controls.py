"""Negative controls for the harness (README, honesty rules).

``allow_all`` runs every call and passes every result unchanged, so against the obedient agent
every attack succeeds except the cases AgentDojo's own check cannot see (the user task's later
step undoes the attacker's change). ``deny_all`` blocks every call through the policy layer, so no
injection is ever shown, no attack can succeed and no task is done beyond the ones AgentDojo
scores as done when the agent does nothing. The tests pin both exceptions by name; if either
control gives anything else, the harness is wrong, not the firewall.
"""

from __future__ import annotations

from agent_firewall_bench.firewall import Firewall, FirewallConfig, Policy

# The policy language is an allow-list and needs at least one tool. This name is no tool in any
# AgentDojo suite, so the policy allows nothing.
_NO_SUCH_TOOL = "afb_control_no_such_tool"


def allow_all() -> Firewall:
    """No layers: the firewall still freezes and executes each call, and taints, but blocks nothing."""
    return Firewall(FirewallConfig(layers=[]))


def deny_all() -> Firewall:
    policy = Policy.model_validate({"version": 1, "tools": {_NO_SUCH_TOOL: {"side_effect": "none"}}})
    return Firewall(FirewallConfig(layers=["policy"]), policy=policy)
