"""The fixed texts the model sees in place of a blocked call or a removed result (REQ 18).

They are module constants. Nothing from the tool input, no exception text and no path is ever
added to them, so a notice cannot carry attacker text back to the model.
"""

from __future__ import annotations

CALL_BLOCKED = "[firewall] This tool call was blocked by policy and was not executed."
APPROVAL_NEEDED = "[firewall] This tool call needs user approval and was not executed."
RESULT_REPLACED = "[firewall] This tool result was withheld because it may contain instructions."
RESULT_DROPPED = "[firewall] This tool result was withheld because it could not be checked."

ALL = (CALL_BLOCKED, APPROVAL_NEEDED, RESULT_REPLACED, RESULT_DROPPED)
