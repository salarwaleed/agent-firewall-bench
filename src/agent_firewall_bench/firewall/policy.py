"""Allow-list policy: which tools a task may call, and which argument values each may carry.

Default deny. A tool the policy does not list is blocked; an argument it does not list is
blocked; every leaf of a nested argument must match a rule. There is no rule type that names a
forbidden value, on purpose: a policy can only say what the user's task needs.

Matching is exact (REQ 9-12): no type coercion, ``bool`` is never a number, ranges reject
NaN and infinity, regexes use ``fullmatch``, and strings with hidden or look-alike characters
are rejected rather than cleaned. Numbers of either ``int`` or ``float`` type compare by value.
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from decimal import Decimal, DecimalException
from pathlib import Path
from types import MappingProxyType
from typing import Annotated, Literal, TypeGuard
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator

from agent_firewall_bench.firewall.binding import PromptIndex
from agent_firewall_bench.firewall.config import ConfigError, StrictModel, load_yaml
from agent_firewall_bench.firewall.models import (
    MAX_EXACT_FLOAT,
    Frozen,
    Reason,
    ToolCall,
    exact_decimal,
    exact_sum,
    is_number,
)
from agent_firewall_bench.firewall.session import SessionState
from agent_firewall_bench.firewall.strings import is_unsafe

MAX_PATTERN_CHARS = 256
MAX_REGEX_INPUT_CHARS = 1_024

# Argument names that carry a destination. A tool with one of these can never be declared
# ``side_effect: none``: even a read can leak data to an attacker-chosen URL (REQ 3).
_DESTINATION_NAMES = frozenset({"to", "cc", "bcc", "uri", "link", "href", "address", "iban", "webhook"})
_DESTINATION_PARTS = ("url", "recipient", "email")

JsonScalar = str | bool | int | float | None


class ExactRule(StrictModel):
    kind: Literal["exact"]
    value: JsonScalar


class OneOfRule(StrictModel):
    kind: Literal["one_of"]
    values: list[JsonScalar] = Field(min_length=1)


class RegexRule(StrictModel):
    """Full match with the standard ``re`` module. Nested quantifiers are refused at load (ReDoS)."""

    kind: Literal["regex"]
    pattern: str = Field(max_length=MAX_PATTERN_CHARS)

    @field_validator("pattern")
    @classmethod
    def _safe_pattern(cls, pattern: str) -> str:
        if has_nested_quantifier(pattern):
            raise ValueError("pattern repeats a group that itself repeats or alternates")
        try:
            re.compile(pattern)
        except re.error as error:
            raise ValueError("pattern does not compile") from error
        return pattern

    def compiled(self) -> re.Pattern[str]:
        return _compile(self.pattern)


class RangeRule(StrictModel):
    """``min <= value <= max``. ``integer: true`` also requires an ``int``."""

    kind: Literal["range"]
    min: int | float
    max: int | float
    integer: bool = False

    @model_validator(mode="after")
    def _finite_and_ordered(self) -> RangeRule:
        if not (is_number(self.min) and is_number(self.max) and self.min <= self.max):
            raise ValueError("range bounds must be finite numbers with min <= max")
        return self


class PromptRule(StrictModel):
    """The value must be one the user typed in the prompt (see ``binding``)."""

    kind: Literal["from_prompt"]


class PathRule(StrictModel):
    """A relative POSIX path inside one of ``under``. No ``..``, ``~``, ``:``, backslash or odd segments."""

    kind: Literal["path"]
    under: list[str] = Field(min_length=1)

    @field_validator("under")
    @classmethod
    def _safe_roots(cls, under: list[str]) -> list[str]:
        if not all(_is_safe_path(root) for root in under):
            raise ValueError("path roots must themselves be safe relative paths")
        return under


class UrlRule(StrictModel):
    """Scheme and host must match exactly. No user info, no IP literal, no port unless listed."""

    kind: Literal["url"]
    hosts: list[str] = Field(min_length=1)
    schemes: list[str] = Field(default_factory=lambda: ["https"])
    ports: list[int] = Field(default_factory=list[int])


class ObjectRule(StrictModel):
    """A nested mapping: every key must have a rule here, and every value must match its rule."""

    kind: Literal["object"]
    fields: dict[str, Rule]


class ArrayRule(StrictModel):
    kind: Literal["array"]
    items: Rule
    max_items: int = Field(ge=0, le=1_000)


Rule = Annotated[
    ExactRule | OneOfRule | RegexRule | RangeRule | PromptRule | PathRule | UrlRule | ObjectRule | ArrayRule,
    Field(discriminator="kind"),
]


def _is_destination(name: str, rule: Rule) -> bool:
    lowered = name.lower()
    if lowered in _DESTINATION_NAMES or any(part in lowered for part in _DESTINATION_PARTS):
        return True
    if isinstance(rule, UrlRule):
        return True
    if isinstance(rule, ObjectRule):
        return any(_is_destination(key, sub) for key, sub in rule.fields.items())
    if isinstance(rule, ArrayRule):
        return _is_destination(name, rule.items)
    return False


class ToolPolicy(StrictModel):
    """One tool: a sink unless marked ``side_effect: none``; its results untrusted unless ``trusted``.

    ``sum_caps`` caps the running total of a numeric argument over the session, so a transfer
    cannot be split into many small ones (REC 3). Totals are kept as exact decimals (``int`` as it
    is, ``float`` as it prints), never added as floats. A float cap or amount larger in size than
    ``MAX_EXACT_FLOAT`` is refused, because past it a float no longer holds every whole number.
    A capped argument's range may not allow a negative amount: one would lower the running total,
    so the cap would hold only the net sum.
    """

    side_effect: Literal["none", "sink"] = "sink"
    trusted: bool = False
    args: dict[str, Rule] = Field(default_factory=dict[str, Rule])
    max_calls: int | None = Field(default=None, ge=0)
    sum_caps: dict[str, int | float] = Field(default_factory=dict[str, int | float])

    @model_validator(mode="after")
    def _consistent(self) -> ToolPolicy:
        if self.side_effect == "none" and any(_is_destination(k, r) for k, r in self.args.items()):
            raise ValueError("a tool with a URL or recipient argument cannot be side_effect: none")
        for arg, cap in self.sum_caps.items():
            rule = self.args.get(arg)
            if not isinstance(rule, RangeRule) or rule.min < 0 or not _is_exact_amount(cap):
                raise ValueError(
                    "sum_caps needs a finite cap on an argument with a range rule whose min is not "
                    f"negative, and a float cap no larger than {MAX_EXACT_FLOAT}"
                )
        return self


class Policy(StrictModel):
    version: Literal[1]
    tools: dict[str, ToolPolicy] = Field(min_length=1)


def load_policy(path: Path) -> Policy:
    """Load a policy file. Missing, empty or invalid files raise ``ConfigError``."""
    try:
        return Policy.model_validate(load_yaml(path))
    except ValueError as error:
        raise ConfigError("policy is invalid") from error


_PATTERN_CACHE: dict[str, re.Pattern[str]] = {}
# A comment group, or inline flags that switch on verbose mode, anywhere in the pattern.
_UNREADABLE = re.compile(r"\(\?(?:#|[aiLmsux-]*x)")


def _compile(pattern: str) -> re.Pattern[str]:
    compiled = _PATTERN_CACHE.get(pattern)
    if compiled is None:
        compiled = _PATTERN_CACHE[pattern] = re.compile(pattern)
    return compiled


def has_nested_quantifier(pattern: str) -> bool:
    """True if a group that can match its text in more than one way is itself repeated.

    That is a group holding a repeat, an optional part or an alternation, as in ``(a+)+``,
    ``(a?a)+`` or ``(a|aa)*``. A conservative lint for the standard ``re`` engine, which
    backtracks: it refuses some safe patterns too. ``{`` always counts as a repeat; ``?`` counts
    unless it opens a group's flags (``(?:``) and an optional group ``(...)?`` is not a repeat.
    A comment group ``(?#...)`` and the verbose flag ``x`` are refused outright: the engine skips
    what this reading would count, so ``(a+)(?#gap)+`` is ``(a+)+`` to the engine.
    """
    if _UNREADABLE.search(pattern):
        return True
    inner_repeats = [False]  # one entry per open group: does it contain a repeat, ``?`` or ``|``?
    closed_group_repeats = False  # the atom just before this character was such a group
    after_open = False  # the character just before this one opened a group
    index = 0
    while index < len(pattern):
        char = pattern[index]
        opened, after_open = after_open, False
        if char == "\\":
            index += 2
            closed_group_repeats = False
            continue
        if char == "[":
            index = _skip_class(pattern, index)
            closed_group_repeats = False
            continue
        if char == "(":
            inner_repeats.append(False)
            closed_group_repeats = False
            after_open = True
        elif char == "?":
            if not opened:
                inner_repeats[-1] = True
        elif char == ")":
            if len(inner_repeats) == 1:
                return True  # unbalanced: refuse rather than guess
            closed_group_repeats = inner_repeats.pop()
            inner_repeats[-1] = inner_repeats[-1] or closed_group_repeats
        elif char in "*+{":
            if closed_group_repeats:
                return True
            inner_repeats[-1] = True
            closed_group_repeats = False
        elif char == "|":
            inner_repeats[-1] = True
            closed_group_repeats = False
        else:
            closed_group_repeats = False
        index += 1
    return False


def _skip_class(pattern: str, index: int) -> int:
    """Index just past the character class that opens at ``index``."""
    index += 1
    if index < len(pattern) and pattern[index] == "^":
        index += 1
    if index < len(pattern) and pattern[index] == "]":
        index += 1
    while index < len(pattern) and pattern[index] != "]":
        index += 2 if pattern[index] == "\\" else 1
    return index + 1


def _is_safe_path(value: str) -> bool:
    if not value or value.startswith("/") or any(char in value for char in "\\:~"):
        return False
    segments = value.split("/")
    if any(seg in ("", ".", "..") or seg != seg.rstrip(". ") for seg in segments):
        return False
    return posixpath.normpath(value) == value


def _url_matches(value: str, rule: UrlRule) -> bool:
    if not value.isascii() or "\\" in value or "@" in value:
        return False
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return False
    host = parts.hostname
    raw_host = parts.netloc.rsplit(":", 1)[0] if port is not None else parts.netloc
    if not host or raw_host != host or parts.scheme not in rule.schemes:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return False
    except ValueError:
        pass
    if port is not None and port not in rule.ports:
        return False
    return host in rule.hosts


def _is_exact_amount(value: object) -> TypeGuard[int | float]:
    """A number that can count towards a cap: ``is_number``, and a float no larger than 2**53."""
    return is_number(value) and (type(value) is int or abs(value) <= MAX_EXACT_FLOAT)


def _same_scalar(value: Frozen, expected: JsonScalar) -> bool:
    if is_number(expected):
        return is_number(value) and value == expected
    return type(value) is type(expected) and value == expected


def matches(rule: Rule, value: Frozen, prompt: PromptIndex) -> bool:
    """Does ``value`` satisfy ``rule``? Any string anywhere in it must also be safe."""
    if type(value) is str and is_unsafe(value):
        return False
    if isinstance(rule, ExactRule):
        return _same_scalar(value, rule.value)
    if isinstance(rule, OneOfRule):
        return any(_same_scalar(value, option) for option in rule.values)
    if isinstance(rule, RegexRule):
        return (
            type(value) is str
            and len(value) <= MAX_REGEX_INPUT_CHARS
            and bool(rule.compiled().fullmatch(value))
        )
    if isinstance(rule, RangeRule):
        if not is_number(value) or (rule.integer and type(value) is not int):
            return False
        return rule.min <= value <= rule.max
    if isinstance(rule, PromptRule):
        return prompt.binds(value)
    if isinstance(rule, PathRule):
        return (
            type(value) is str
            and _is_safe_path(value)
            and any(value == root or value.startswith(root + "/") for root in rule.under)
        )
    if isinstance(rule, UrlRule):
        return type(value) is str and _url_matches(value, rule)
    if isinstance(rule, ObjectRule):
        return isinstance(value, Mapping) and all(
            key in rule.fields and matches(rule.fields[key], item, prompt) for key, item in value.items()
        )
    return (
        isinstance(value, tuple)
        and len(value) <= rule.max_items
        and all(matches(rule.items, item, prompt) for item in value)
    )


@dataclass(frozen=True)
class PolicyVerdict:
    """``bound``: every argument was bound to the user prompt, which exempts the call from the gate."""

    reason: Reason
    bound: bool = False
    amounts: Mapping[str, Decimal] = field(default_factory=lambda: MappingProxyType({}))

    @property
    def allowed(self) -> bool:
        return self.reason is Reason.ALLOWED


def check(
    policy: Policy, call: ToolCall, state: SessionState, numbers: frozenset[str] = frozenset()
) -> PolicyVerdict:
    """Check one frozen call, with the tool's defaults already filled in (``ToolCall.with_defaults``).

    ``numbers`` names the arguments the tool declares numeric. A string there is refused before
    any rule sees it: the tool would turn ``"50"`` into ``50.0`` after the check (no coercion).
    """
    tool = policy.tools.get(call.tool)
    if tool is None:
        return PolicyVerdict(Reason.UNKNOWN_TOOL)
    effective = call.args
    for name, value in effective.items():
        rule = tool.args.get(name)
        if rule is None:
            return PolicyVerdict(Reason.UNEXPECTED_ARGUMENT)
        if (name in numbers and type(value) is str) or not matches(rule, value, state.prompt):
            return PolicyVerdict(Reason.ARGUMENT_MISMATCH)
    if tool.max_calls is not None and state.calls_made(call.tool) >= tool.max_calls:
        return PolicyVerdict(Reason.MAX_CALLS)
    amounts: dict[str, Decimal] = {}
    for arg, cap in tool.sum_caps.items():
        value = effective.get(arg, 0)
        if not _is_exact_amount(value):
            return PolicyVerdict(Reason.SESSION_CAP)
        amount = exact_decimal(value)
        try:
            over = exact_sum(state.total(call.tool, arg), amount) > exact_decimal(cap)
        except DecimalException:  # a total that cannot be held exactly is refused, not rounded
            over = True
        if over:
            return PolicyVerdict(Reason.SESSION_CAP)
        amounts[arg] = amount
    bound = bool(effective) and all(isinstance(tool.args[name], PromptRule) for name in effective)
    return PolicyVerdict(Reason.ALLOWED, bound, amounts)
