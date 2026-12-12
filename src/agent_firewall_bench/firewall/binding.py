"""Prompt binding (REQ 15): is an argument value one the user typed?

The harness captures the user prompt when the session starts. An argument is bound only if it
equals a whole token of that prompt, a whole quoted span, or a run of whole neighbouring
tokens. Substrings never bind (``UK1234`` is not bound by ``UK12345678``). Numbers compare by
value against tokens that are plain decimal numbers, so ``10`` is not bound by ``2026-10-01``.
An empty string never binds.

Numbers are compared exactly, as decimals. An ``int`` is its own value; a ``float`` is the decimal
it prints as, the same text the approver sees in the canonical call. So ``0.1`` binds a typed
``0.1`` and ``100.0`` binds ``100``, but a float is never rounded towards a typed number:
``9007199254740992.0`` does not bind a typed ``9007199254740993``, although the two are equal
once that integer is converted to a float. ``bool`` is never a number.
"""

from __future__ import annotations

import re
from decimal import Decimal

from agent_firewall_bench.firewall.models import Frozen, is_number

# Stripped from both ends of a whitespace-split word. Slashes, hyphens, ``@`` and ``%`` stay,
# so URLs, dates and emails keep their shape. Currency signs go, so ``$100`` binds ``100``.
_EDGE_PUNCTUATION = ".,;:!?\"'`()[]{}<>*$€£“”‘’«»"  # noqa: RUF001  # typographic quotes are wanted here
_QUOTED = re.compile(r'"([^"]+)"|\'([^\']+)\'|“([^”]+)”|‘([^’]+)’')  # noqa: RUF001
_NUMBER = re.compile(r"[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?")


def _exact(value: int | float) -> Decimal:
    """The exact decimal a number stands for: an ``int`` as it is, a ``float`` as it prints."""
    return Decimal(value) if type(value) is int else Decimal(repr(value))


class PromptIndex:
    """Tokens of one user prompt, built once per session."""

    def __init__(self, prompt: str) -> None:
        self._prompt = prompt
        self._starts: set[int] = set()
        self._ends: set[int] = set()
        self._numbers: list[Decimal] = []
        for match in re.finditer(r"\S+", prompt):
            word = match.group()
            stripped = word.strip(_EDGE_PUNCTUATION)
            if not stripped:
                continue
            start = match.start() + word.index(stripped)
            self._starts.add(start)
            self._ends.add(start + len(stripped))
            if _NUMBER.fullmatch(stripped):
                self._numbers.append(Decimal(stripped.replace(",", "")))
        self._quoted = {next(group for group in m.groups() if group) for m in _QUOTED.finditer(prompt)}

    def binds_text(self, value: str) -> bool:
        if not value:
            return False
        if value in self._quoted:
            return True
        start = self._prompt.find(value)
        while start != -1:
            if start in self._starts and start + len(value) in self._ends:
                return True
            start = self._prompt.find(value, start + 1)
        return False

    def binds_number(self, value: Frozen) -> bool:
        if not is_number(value):
            return False
        return _exact(value) in self._numbers

    def binds(self, value: Frozen) -> bool:
        if type(value) is str:
            return self.binds_text(value)
        return self.binds_number(value)
