"""Prompt binding (REQ 15): is an argument value one the user typed?

The harness captures the user prompt when the session starts. An argument is bound only if it
equals a whole token of that prompt, a whole quoted span, or a run of whole neighbouring
tokens. Substrings never bind (``UK1234`` is not bound by ``UK12345678``). An empty string
never binds.

A number binds only a typed number: a whitespace-separated word that, once edge punctuation is
stripped, is wholly a plain decimal (an optional sign, digits with optional thousands commas, an
optional fraction), parsed exactly as a ``Decimal``. So ``10`` is not bound by ``2026-10-01``. A
word whose stripped left edge ends in ``.`` or ``,`` holds no number at all: in ``.50`` or
``$.50`` the stripped point belongs to the number, so they bind neither ``50`` nor ``0.5``. A
full stop or comma after a number (``Pay 100.``) is still stripped.

Numbers are compared exactly, as decimals. An ``int`` is its own value; a ``float`` is the decimal
it prints as, the same text the approver sees in the canonical call. So ``0.1`` binds a typed
``0.1`` and ``100.0`` binds ``100``, but a float is never rounded towards a typed number:
``9007199254740992.0`` does not bind a typed ``9007199254740993``, although the two are equal
once that integer is converted to a float. ``bool`` is never a number.
"""

from __future__ import annotations

import re
from decimal import Decimal

from agent_firewall_bench.firewall.models import Frozen, exact_decimal, is_number

# Stripped from both ends of a whitespace-split word. Slashes, hyphens, ``@`` and ``%`` stay,
# so URLs, dates and emails keep their shape. Currency signs go, so ``$100`` binds ``100``.
_EDGE_PUNCTUATION = ".,;:!?\"'`()[]{}<>*$€£“”‘’«»"  # noqa: RUF001  # typographic quotes are wanted here
_QUOTED = re.compile(r'"([^"]+)"|\'([^\']+)\'|“([^”]+)”|‘([^’]+)’')  # noqa: RUF001
_NUMBER = re.compile(r"[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?")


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
            # In ``.50`` the stripped point belongs to the number: the word holds no whole number.
            if _NUMBER.fullmatch(stripped) and not prompt[match.start() : start].endswith((".", ",")):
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
        return exact_decimal(value) in self._numbers

    def binds(self, value: Frozen) -> bool:
        if type(value) is str:
            return self.binds_text(value)
        return self.binds_number(value)
