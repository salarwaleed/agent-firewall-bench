"""Per-session state: taint, call counts, running totals, one-shot approvals, pinned tools."""

from __future__ import annotations

import secrets
from collections.abc import Mapping
from decimal import Decimal

from agent_firewall_bench.firewall.binding import PromptIndex
from agent_firewall_bench.firewall.models import FirewallError, exact_sum


class SessionState:
    """Everything one session (one benchmark case) remembers. Create one per case; never share it.

    The user prompt is captured once, by the harness, when the session starts; nothing the model
    sends can supply or amend it. Taint only goes from clean to tainted: there is no way back.
    ``marker`` is the random tag of the untrusted-content envelope; pass one only in tests.
    """

    def __init__(self, prompt: str, *, marker: str | None = None) -> None:
        if type(prompt) is not str:
            raise FirewallError("prompt is not a string")
        self._prompt = PromptIndex(prompt)
        self._tainted = False
        self.marker = marker if marker is not None else secrets.token_hex(8)
        self.pinned: frozenset[str] | None = None
        self.approval_requests = 0
        self._calls: dict[str, int] = {}
        self._totals: dict[tuple[str, str], Decimal] = {}
        self._approvals: set[str] = set()

    @property
    def prompt(self) -> PromptIndex:
        return self._prompt

    @property
    def tainted(self) -> bool:
        return self._tainted

    def taint(self) -> None:
        self._tainted = True

    def calls_made(self, tool: str) -> int:
        return self._calls.get(tool, 0)

    def total(self, tool: str, arg: str) -> Decimal:
        """The exact running total of one argument over the calls allowed so far."""
        return self._totals.get((tool, arg), Decimal(0))

    def record_call(self, tool: str, amounts: Mapping[str, Decimal]) -> None:
        self._calls[tool] = self.calls_made(tool) + 1
        for arg, amount in amounts.items():
            self._totals[(tool, arg)] = exact_sum(self.total(tool, arg), amount)

    def grant_approval(self, call_sha256: str) -> None:
        """Approve one exact call, once: ``decision.call.sha256()`` of a ``needs_approval`` decision."""
        self._approvals.add(call_sha256)

    def consume_approval(self, call_sha256: str) -> bool:
        if call_sha256 in self._approvals:
            self._approvals.discard(call_sha256)
            return True
        return False
