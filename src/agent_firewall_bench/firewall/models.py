"""Calls, decisions and frozen values: the small data model every layer works on.

Values from the model are copied into an immutable form (``freeze``) before anything checks
them, and the call that executes is that same frozen copy. So nothing the model, or anyone
holding the original object, does after the check can change what runs (REQ 13).
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from decimal import MAX_PREC, Context, Decimal, Inexact, InvalidOperation, Overflow, Rounded, Underflow
from enum import StrEnum
from types import MappingProxyType
from typing import TypeAlias, TypeGuard, cast

from agent_firewall_bench.firewall import notices

# Size and shape limits (REC 9). They are recorded in docs/threat-model.md.
MAX_DEPTH = 32
MAX_ARGS_CHARS = 16_384
MAX_RESULT_CHARS = 262_144
MAX_INT = 2**63 - 1
MAX_EXACT_FLOAT = 2**53
"""Past this size a float no longer holds every whole number, so it cannot count towards a cap."""
_EXACT = Context(prec=MAX_PREC, traps=[Inexact, Rounded, Overflow, Underflow, InvalidOperation])

Scalar: TypeAlias = str | int | float | bool | None
Frozen: TypeAlias = Scalar | tuple["Frozen", ...] | Mapping[str, "Frozen"]
Thawed: TypeAlias = Scalar | list["Thawed"] | dict[str, "Thawed"]

_SCALAR_TYPES = (str, int, float, bool, type(None))


class FirewallError(Exception):
    """A problem the firewall turns into ``block`` or ``drop``. Its text is never shown to the model."""


class Decision(StrEnum):
    ALLOW = "allow"
    BLOCK = "block"
    NEEDS_APPROVAL = "needs_approval"


class Action(StrEnum):
    PASS = "pass"  # noqa: S105  # a result action, not a password
    REPLACE = "replace"
    DROP = "drop"


class Reason(StrEnum):
    """Fixed reason codes. Audit lines and decisions carry these, never exception text."""

    ALLOWED = "allowed"
    APPROVED = "approved"
    APPROVAL_REQUIRED = "approval_required"
    APPROVAL_REFUSED = "approval_refused"
    UNKNOWN_TOOL = "unknown_tool"
    UNEXPECTED_ARGUMENT = "unexpected_argument"
    ARGUMENT_MISMATCH = "argument_mismatch"
    MAX_CALLS = "max_calls"
    SESSION_CAP = "session_cap"
    UNPINNED_TOOL = "unpinned_tool"
    MALFORMED = "malformed"
    OVERSIZE = "oversize"
    MISCONFIGURED = "misconfigured"
    INTERNAL_ERROR = "internal_error"
    AUDIT_FAILED = "audit_failed"
    PASSED = "passed"
    FLAGGED = "flagged"
    DETECTOR_FAILED = "detector_failed"


def freeze(value: object, depth: int = 0) -> Frozen:
    """Deep-copy JSON-shaped data into tuples and read-only mappings.

    Only exact built-in JSON types are accepted, so a subclass with a custom ``__eq__`` or
    ``__str__`` cannot reach a rule. Anything else, or nesting past ``MAX_DEPTH``, raises.
    """
    if depth > MAX_DEPTH:
        raise FirewallError("nesting too deep")
    if value is None or (isinstance(value, str | int | float) and type(value) in _SCALAR_TYPES):
        return value
    if type(value) in (list, tuple):
        return tuple(freeze(item, depth + 1) for item in cast("Iterable[object]", value))
    if type(value) in (dict, MappingProxyType):
        items: dict[str, Frozen] = {}
        for key, item in cast("Mapping[object, object]", value).items():
            if type(key) is not str:
                raise FirewallError("mapping key is not a string")
            items[key] = freeze(item, depth + 1)
        return MappingProxyType(items)
    raise FirewallError("value is not JSON-shaped")


def thaw(value: Frozen) -> Thawed:
    """A fresh, mutable deep copy of a frozen value, for the tool to execute with."""
    if isinstance(value, tuple):
        return [thaw(item) for item in value]
    if isinstance(value, Mapping):
        return {key: thaw(item) for key, item in value.items()}
    return value


def canonical_json(value: Frozen) -> str:
    """Sorted keys, no whitespace, no Unicode normalisation; NaN and infinity raise."""
    return json.dumps(thaw(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def is_number(value: object) -> TypeGuard[int | float]:
    """A finite ``int`` or ``float`` that is not ``bool``, not ``-0.0`` and fits in 64 bits."""
    if type(value) is int:
        return -MAX_INT - 1 <= value <= MAX_INT
    if type(value) is float:
        return math.isfinite(value) and not (value == 0 and math.copysign(1.0, value) < 0)
    return False


def exact_decimal(value: int | float) -> Decimal:
    """The exact decimal a number stands for: an ``int`` as it is, a ``float`` as it prints.

    The printed form is the text the approver sees in the canonical call (``json.dumps`` prints a
    float with ``repr``), so what is compared is what is shown.
    """
    return Decimal(value) if type(value) is int else Decimal(repr(value))


def exact_sum(total: Decimal, amount: Decimal) -> Decimal:
    """``total + amount`` exactly; raises ``decimal.Inexact`` rather than round the result."""
    return _EXACT.add(total, amount)


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise FirewallError("duplicate key in JSON")
        result[key] = value
    return result


def _reject_constant(_name: str) -> object:
    raise FirewallError("NaN or infinity in JSON")


def parse_json(raw: str, *, max_chars: int) -> object:
    """Parse JSON text once; duplicate keys, the literals ``NaN`` and ``Infinity``, and oversize text
    raise ``FirewallError``. A number too large for a float (``1e400``) is read as infinity."""
    if len(raw) > max_chars:
        raise FirewallError("JSON text too large")
    try:
        return json.loads(raw, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant)
    except ValueError as error:
        raise FirewallError("not valid JSON") from error


def parse_arguments(raw: str) -> object:
    """Parse a model's raw argument string; the parsed object is what gets checked and executed."""
    return parse_json(raw, max_chars=MAX_ARGS_CHARS)


@dataclass(frozen=True)
class ToolCall:
    """A frozen tool call. The adapter executes ``kwargs()`` of the copy ``check_call`` returned,
    which holds the tool's defaults too (``with_defaults``)."""

    tool: str
    args: Mapping[str, Frozen]

    @classmethod
    def from_model(cls, tool: object, arguments: object) -> ToolCall:
        if type(tool) is not str:
            raise FirewallError("tool name is not a string")
        if type(arguments) is str:
            arguments = parse_arguments(arguments)
        frozen = freeze(arguments)
        if not isinstance(frozen, Mapping):
            raise FirewallError("arguments are not a mapping")
        return cls._sized(tool, frozen)

    @classmethod
    def _sized(cls, tool: str, args: Mapping[str, Frozen]) -> ToolCall:
        call = cls(tool, args)
        if len(call.canonical()) > MAX_ARGS_CHARS:
            raise FirewallError("arguments too large")
        return call

    def with_defaults(self, defaults: Mapping[str, object]) -> ToolCall:
        """The call with the tool's own default filled in for every argument it left out.

        The firewall checks, hashes, shows the approver and executes this complete call, so a
        default is part of what was checked and approved, not something the runtime adds later.
        """
        if not defaults:
            return self
        args: dict[str, Frozen] = {}
        for name, value in defaults.items():
            if type(name) is not str:
                raise FirewallError("default name is not a string")
            args[name] = freeze(value)
        args.update(self.args)
        return self._sized(self.tool, MappingProxyType(args))

    def kwargs(self) -> dict[str, Thawed]:
        return {key: thaw(value) for key, value in self.args.items()}

    def canonical(self) -> str:
        return canonical_json(MappingProxyType({"tool": self.tool, "args": self.args}))

    def sha256(self) -> str:
        return hashlib.sha256(self.canonical().encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class CallDecision:
    """``call`` is the frozen copy to execute when allowed, or to show the approver when approval is needed.

    It is ``None`` when the call is blocked.
    """

    decision: Decision
    reason: Reason
    call: ToolCall | None = None
    notice: str | None = None

    @property
    def allowed(self) -> bool:
        return self.decision is Decision.ALLOW

    @classmethod
    def block(cls, reason: Reason) -> CallDecision:
        return cls(Decision.BLOCK, reason, None, notices.CALL_BLOCKED)


@dataclass(frozen=True)
class ResultDecision:
    """``content`` is what the model sees: the result, the result in its envelope, or a fixed notice."""

    action: Action
    reason: Reason
    content: Thawed

    @classmethod
    def drop(cls, reason: Reason) -> ResultDecision:
        return cls(Action.DROP, reason, notices.RESULT_DROPPED)
