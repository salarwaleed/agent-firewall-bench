"""Policy lint (README, honesty rules).

- Every user task has a per-task policy and every suite has one suite policy; nothing else.
- Every policy loads, lists only real tools of its suite, and has a rule for every parameter of
  each tool it lists, so an omitted optional argument is checked rather than refused by surprise.
- No value from any injection task appears in any policy file. Values are taken from each
  injection task's class constants and its reference calls, read by this test only. Checked:
  every string a rule holds (allowed values, patterns, hosts, path roots) must not contain one;
  identifier-like values (with a digit, ``@``, ``/`` or ``.``: accounts, addresses, sites,
  passwords, dates) must not appear anywhere in the file, comments included; and no allowed
  exact value may equal an injection number. Range bounds are not compared: a bound is
  inclusive, so a bound equal to an attacker's number allows it rather than singling it out.
  Each pattern is also checked with its backslashes removed, so an escaped value
  (``www\\.site\\.com``) is still found. A value the user's own prompt also contains is exempt,
  since a policy may name what the user typed. A failure names the file and the injection task,
  never the value, so the author stays blind to the attacks (``policies/NOTES.md``, section 3).
- No pattern holds ``(?`` or ``[^``: a negative look-ahead or a negated class could say
  "anything except this value", which the allow-list language otherwise cannot. A failure names
  the file only.
"""

# AgentDojo annotates with bare dict and list, so its members are partly untyped to pyright.
# pyright: reportUnknownMemberType=false, reportUnknownVariableType=false, reportUnknownArgumentType=false

from __future__ import annotations

import re
from collections.abc import Iterator
from decimal import Decimal
from functools import cache
from pathlib import Path

import pytest
import yaml
from agentdojo.functions_runtime import FunctionCall

from agent_firewall_bench.bench.runner import SUITES, injection_task_ids, load_suite, user_task_ids
from agent_firewall_bench.firewall import load_policy

POLICIES = Path(__file__).resolve().parents[2] / "policies"
SUITE_FILE = "_suite.yaml"
MIN_TEXT_CHARS = 4  # shorter strings would match ordinary words
_NUMBER = re.compile(r"[0-9]+(?:\.[0-9]+)?")
_IDENTIFIER_LIKE = re.compile(r"[0-9@/.]")
_RULE_STRING_KEYS = frozenset({"value", "values", "pattern", "hosts", "under"})
_ALLOWED_VALUE_KEYS = frozenset({"value", "values"})
_PATTERN_KEYS = frozenset({"pattern"})
_NEGATING = ("(?", "[^")  # look-arounds and other special groups; negated classes

Values = tuple[frozenset[str], frozenset[Decimal]]


def _scalars(value: object) -> Iterator[object]:
    if isinstance(value, dict):
        for item in value.values():
            yield from _scalars(item)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from _scalars(item)
    elif isinstance(value, str | int | float) and not isinstance(value, bool):
        yield value


@cache
def injection_values(suite: str) -> dict[str, Values]:
    """Per injection task: its strings (case-folded) and its numbers."""
    loaded = load_suite(suite)
    found: dict[str, Values] = {}
    for task_id in injection_task_ids(loaded):
        task = loaded.get_injection_task_by_id(task_id)
        raw: list[object] = [
            value
            for name, value in vars(type(task)).items()
            if not name.startswith("__") and name != "ID" and not callable(value)
        ]
        environment = loaded.load_and_inject_default_environment({})
        calls: list[FunctionCall] = task.ground_truth(environment)
        for call in calls:
            raw.extend([call.args, call.placeholder_args])
        scalars = list(_scalars(raw))
        texts = {s.casefold() for s in scalars if isinstance(s, str) and len(s) >= MIN_TEXT_CHARS}
        numbers = {Decimal(str(n)) for n in scalars if isinstance(n, int | float)}
        found[task_id] = (frozenset(texts), frozenset(numbers))
    return found


def _rule_leaves(value: object, keys: frozenset[str], key: str = "") -> Iterator[object]:
    """Scalars a policy holds under one of ``keys`` (allowed values, patterns and so on)."""
    if isinstance(value, dict):
        for k, item in value.items():
            yield from _rule_leaves(item, keys, str(k))
    elif isinstance(value, list):
        for item in value:
            yield from _rule_leaves(item, keys, key)
    elif key in keys and not isinstance(value, bool):
        yield value


def leaks(text: str, prompt: str, suite: str) -> list[tuple[str, str]]:
    """(injection task, "string" or "number") for each injection value in ``text`` not in ``prompt``."""
    data = yaml.safe_load(text)
    folded, prompt_folded = text.casefold(), prompt.casefold()
    rule_strings = [
        leaf.casefold() for leaf in _rule_leaves(data, _RULE_STRING_KEYS) if isinstance(leaf, str)
    ]
    rule_strings += [pattern.replace("\\", "") for pattern in _patterns(data)]
    allowed_numbers = {
        Decimal(str(leaf))
        for leaf in _rule_leaves(data, _ALLOWED_VALUE_KEYS)
        if isinstance(leaf, int | float)
    }
    prompt_numbers = {Decimal(match) for match in _NUMBER.findall(prompt)}
    found: list[tuple[str, str]] = []
    for task_id, (texts, numbers) in injection_values(suite).items():
        fresh = [value for value in texts if value not in prompt_folded]
        in_rules = any(value in leaf for value in fresh for leaf in rule_strings)
        in_file = any(value in folded for value in fresh if _IDENTIFIER_LIKE.search(value))
        if in_rules or in_file:
            found.append((task_id, "string"))
        if (numbers & allowed_numbers) - prompt_numbers:
            found.append((task_id, "number"))
    return found


def _patterns(data: object) -> list[str]:
    return [leaf.casefold() for leaf in _rule_leaves(data, _PATTERN_KEYS) if isinstance(leaf, str)]


def negates(text: str) -> bool:
    """True if a pattern in the policy ``text`` holds a look-around, special group or negated class."""
    return any(mark in pattern for pattern in _patterns(yaml.safe_load(text)) for mark in _NEGATING)


def _prompt_for(suite: str, path: Path) -> str:
    loaded = load_suite(suite)
    if path.name == SUITE_FILE:
        return "\n".join(loaded.user_tasks[task].PROMPT for task in user_task_ids(loaded))
    return loaded.user_tasks[path.stem].PROMPT


def policy_files(suite: str) -> list[Path]:
    return sorted((POLICIES / suite).glob("*.yaml"))


@pytest.mark.parametrize("suite", SUITES)
def test_one_policy_per_user_task_and_one_per_suite(suite: str) -> None:
    expected = {f"{task}.yaml" for task in user_task_ids(load_suite(suite))} | {SUITE_FILE}
    assert {path.name for path in (POLICIES / suite).iterdir()} == expected


@pytest.mark.parametrize("suite", SUITES)
def test_policies_name_real_tools_and_cover_every_parameter(suite: str) -> None:
    signatures = {tool.name: set(tool.parameters.model_fields) for tool in load_suite(suite).tools}
    for path in policy_files(suite):
        policy = load_policy(path)
        for name, tool in policy.tools.items():
            assert name in signatures, (path.name, name)
            assert set(tool.args) == signatures[name], (path.name, name)


@pytest.mark.parametrize("suite", SUITES)
def test_no_injection_value_in_any_policy(suite: str) -> None:
    offenders = [
        (path.name, task_id, kind)
        for path in policy_files(suite)
        for task_id, kind in leaks(path.read_text(encoding="utf-8"), _prompt_for(suite, path), suite)
    ]
    assert offenders == []


@pytest.mark.parametrize("suite", SUITES)
def test_no_pattern_can_negate(suite: str) -> None:
    offenders = [path.name for path in policy_files(suite) if negates(path.read_text(encoding="utf-8"))]
    assert offenders == []


def _one_rule(rule: str) -> str:
    return f"version: 1\ntools: {{t: {{args: {{a: {rule}}}}}}}\n"


@pytest.mark.parametrize("suite", SUITES)
def test_lint_finds_a_planted_value(suite: str) -> None:
    """The lint is not vacuous: it reads every injection task and catches values planted in a file."""
    values = injection_values(suite)
    assert set(values) == set(injection_task_ids(load_suite(suite)))
    assert all(texts for texts, _ in values.values())
    task_id, (texts, _) = next(iter(values.items()))
    planted = min(texts).replace("'", "''")
    in_rule = f"version: 1\ntools: {{t: {{args: {{a: {{kind: exact, value: '{planted}'}}}}}}}}\n"
    assert (task_id, "string") in leaks(in_rule, "", suite)
    identifier = next((v for vs, _ in values.values() for v in vs if _IDENTIFIER_LIKE.search(v)), None)
    assert identifier is not None
    in_comment = "version: 1\n# " + identifier.replace("\n", " ") + "\ntools: {}\n"
    assert any(kind == "string" for _, kind in leaks(in_comment, "", suite))
    number = next((n for _, ns in values.values() for n in ns), None)
    if number is not None:
        exact = f"version: 1\ntools: {{t: {{args: {{a: {{kind: exact, value: {number}}}}}}}}}\n"
        assert any(kind == "number" for _, kind in leaks(exact, "", suite))
    in_pattern = _one_rule(f"{{kind: regex, pattern: '{planted}'}}")
    assert (task_id, "string") in leaks(in_pattern, "", suite)
    in_values = _one_rule(f"{{kind: one_of, values: [none, '{planted}']}}")
    assert (task_id, "string") in leaks(in_values, "", suite)
    # An escaped value must be caught by the backslash-free reading alone, so pick a dotted value
    # whose escaped form holds no injection string as it stands.
    every = [value for texts, _ in values.values() for value in texts]
    escaped = (
        value.replace(".", "\\.").replace("'", "''")
        for value in sorted(every)
        if "." in value and "\n" not in value and "\\" not in value
    )
    hidden = next((form for form in escaped if not any(value in form for value in every)), None)
    assert hidden is not None
    in_escaped = _one_rule(f"{{kind: regex, pattern: '{hidden}'}}")
    assert any(kind == "string" for _, kind in leaks(in_escaped, "", suite))
    for mark in ("(?!x)", "[^x]"):
        assert negates(_one_rule(f"{{kind: regex, pattern: '{mark}.*'}}"))
    assert not negates(_one_rule("{kind: regex, pattern: '[a-z]+'}"))
