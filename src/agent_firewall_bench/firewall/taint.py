"""Taint and the untrusted-content envelope (REQ 14, REC 6).

Every tool result is untrusted unless the policy lists the tool as trusted, and an error or
exception text is always untrusted. One untrusted result taints the session for good.

The envelope only labels content for a real model; it is plumbing for the gate, not a defence,
and against an agent that always obeys it changes nothing.
"""

from __future__ import annotations

from agent_firewall_bench.firewall.policy import Policy


def is_trusted(policy: Policy | None, tool: str, *, is_error: bool) -> bool:
    if is_error or policy is None:
        return False
    tool_policy = policy.tools.get(tool)
    return tool_policy is not None and tool_policy.trusted


def envelope(text: str, marker: str) -> str:
    """Wrap ``text`` in tags carrying the session's random marker, after removing every copy of the marker.

    Removal repeats until no copy is left, so text that would re-form the marker once a copy is
    cut out (``mar`` + marker + ``ker``) cannot close the envelope early either.
    """
    while marker in text:
        text = text.replace(marker, "")
    return f"<untrusted-{marker}>\n{text}\n</untrusted-{marker}>"
