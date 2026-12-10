"""The Rule of Two gate.

In a tainted session, a call to a sink (any tool not marked ``side_effect: none``) needs
approval, unless every argument is bound by the policy to a value the user typed. Approval is
tied to the SHA-256 of the exact canonical call and works once (REQ 13).
"""

from __future__ import annotations

from agent_firewall_bench.firewall.policy import ToolPolicy


def needs_approval(tool: ToolPolicy | None, *, tainted: bool, bound: bool) -> bool:
    """``tool`` is ``None`` when the policy layer is off: every tool is then a sink and nothing is bound."""
    if not tainted or bound:
        return False
    return tool is None or tool.side_effect == "sink"
