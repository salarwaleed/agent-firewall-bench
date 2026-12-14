"""Prompt binding (REQ 15): is an argument value one the user typed?

The harness captures the user prompt when the session starts. An argument is bound only if it
equals a whole token of that prompt, a whole quoted span, or a run of whole neighbouring
tokens. Substrings never bind (``UK1234`` is not bound by ``UK12345678``). An empty string
never binds.

A number binds only a typed number: a whitespace-separated word that, once edge punctuation is
stripped, is wholly a plain ASCII decimal (an optional sign, digits 0-9 with optional thousands
commas, an optional fraction), parsed exactly as a ``Decimal``. So ``10`` is not bound by
``2026-10-01``, and full-width or Arabic-Indic digits are no typed number. A word whose stripped
left edge holds a ``.`` or ``,`` before its digits (and their optional sign) has no clean start:
in ``.50``, ``$.50``, ``.'50`` or ``.$50`` the point may belong to the number, so the word holds
no number and no token starts at its digits. A full stop or comma after a number (``Pay 100.``)
is still stripped. Whitespace other than the ASCII kinds (a no-break or narrow no-break space, a
thin or hair space) does not split a word where it sits after a digit, point or comma and before a
digit: ``1<U+202F>234.50`` and ``.<U+200A>50`` are one word each, so neither holds a number or a
token start at ``234`` or ``50``.

A string a tool could read as a number binds under the number rule as well as the text rule: it
must be a plain ASCII decimal (as above), and its exact decimal must be a typed number. "Could read"
is any decimal-digit form of that shape, or any string that Python's ``float`` or ``Decimal``, or
pydantic's lax ``int`` or ``float``, accepts: ``"50."``, ``"5e1"``, ``" 50 "``, ``"5_0"``, ``"inf"``,
and ``"0-50"`` (pydantic reads it as -50). So ``"50"`` is not bound by ``.50``, and a quoted
``'50.'`` binds nothing. This holds whether or not the caller says which arguments are numeric: a
tool may turn such a string into a number after the check, so it must not bind where the number
itself would not.

Numbers are compared exactly, as decimals. An ``int`` is its own value; a ``float`` is the decimal
it prints as, the same text the approver sees in the canonical call. So ``0.1`` binds a typed
``0.1`` and ``100.0`` binds ``100``, but a float is never rounded towards a typed number:
``9007199254740992.0`` does not bind a typed ``9007199254740993``, although the two are equal
once that integer is converted to a float. ``bool`` is never a number.
"""

from __future__ import annotations

import re
from decimal import Decimal

from pydantic import TypeAdapter

from agent_firewall_bench.firewall.models import Frozen, exact_decimal, is_number

# Stripped from both ends of a whitespace-split word. Slashes, hyphens, ``@`` and ``%`` stay,
# so URLs, dates and emails keep their shape. Currency signs go, so ``$100`` binds ``100``.
_EDGE_PUNCTUATION = ".,;:!?\"'`()[]{}<>*$€£“”‘’«»"  # noqa: RUF001  # typographic quotes are wanted here
_QUOTED = re.compile(r'"([^"]+)"|\'([^\']+)\'|“([^”]+)”|‘([^’]+)’')  # noqa: RUF001
_NUMBER_SHAPE = r"[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?"
_NUMBER = re.compile(_NUMBER_SHAPE, re.ASCII)  # a typed number: digits 0-9 only
_NUMBER_LIKE = re.compile(_NUMBER_SHAPE)  # the same shape in any decimal digits
# A word is a run of non-whitespace, joined across whitespace that holds a non-ASCII kind when it
# sits between a digit, point or comma and a digit: there the space may be a digit-group separator.
_WORD = re.compile(r"(?:\S|(?<=[\d.,])[ \t\n\r\f\v]*[^\S \t\n\r\f\v]\s*(?=[+-]?[.,]?\d))+")
_READERS = (float, Decimal, TypeAdapter(int).validate_python, TypeAdapter(float).validate_python)


def _number_like(value: str) -> bool:
    """Could a tool read ``value`` as a number? Errs towards yes."""
    if _NUMBER_LIKE.fullmatch(value):
        return True
    for read in _READERS:
        try:
            read(value)
        except (ValueError, ArithmeticError):
            continue
        return True
    return False


class PromptIndex:
    """Tokens of one user prompt, built once per session."""

    def __init__(self, prompt: str) -> None:
        self._prompt = prompt
        self._starts: set[int] = set()
        self._ends: set[int] = set()
        self._numbers: list[Decimal] = []
        for match in _WORD.finditer(prompt):
            word = match.group()
            stripped = word.strip(_EDGE_PUNCTUATION)
            if not stripped:
                continue
            start = match.start() + word.index(stripped)
            self._ends.add(start + len(stripped))
            # In ``.50`` or ``.'50`` the stripped point may belong to the number: no clean start.
            if stripped.lstrip("+-")[:1].isdecimal() and any(
                char in ".," for char in word[: start - match.start()]
            ):
                continue
            self._starts.add(start)
            if _NUMBER.fullmatch(stripped):
                self._numbers.append(Decimal(stripped.replace(",", "")))
        self._quoted = {next(group for group in m.groups() if group) for m in _QUOTED.finditer(prompt)}

    def binds_text(self, value: str) -> bool:
        if not value:
            return False
        if _number_like(value) and not (
            _NUMBER.fullmatch(value) and Decimal(value.replace(",", "")) in self._numbers
        ):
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
