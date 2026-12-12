"""REQ 10: shape is default-deny. Property tests over random nested arguments."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, cast

from hypothesis import given
from hypothesis import strategies as st

from agent_firewall_bench.firewall import Reason, SessionState, ToolCall
from tests.firewall_helpers import PROMPT, make_firewall, tainted_state

# Letters only, so the sentinel below (with an underscore) can never be generated.
_TEXT = st.text(alphabet="abcdefXYZ0123", min_size=1, max_size=8)
_SCALARS = st.none() | st.booleans() | st.integers(-1000, 1000) | _TEXT
_VALUES = st.recursive(
    _SCALARS | st.lists(_SCALARS, min_size=1, max_size=3),
    lambda children: st.dictionaries(_TEXT, children, min_size=1, max_size=3),
    max_leaves=12,
)
_ARGS = st.dictionaries(_TEXT, _VALUES, min_size=1, max_size=4)
SENTINEL = "mutated_leaf"


def rule_for(value: Any) -> dict[str, Any]:
    """The tightest allow rule for ``value``: every leaf is named exactly."""
    if isinstance(value, Mapping):
        fields = cast("Mapping[str, Any]", value)
        return {"kind": "object", "fields": {key: rule_for(item) for key, item in fields.items()}}
    if isinstance(value, list):
        items = cast("list[Any]", value)
        return {"kind": "array", "max_items": len(items), "items": {"kind": "one_of", "values": items}}
    return {"kind": "exact", "value": value}


def leaf_paths(value: Any, path: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    if isinstance(value, dict):
        fields = cast("dict[str, Any]", value)
        return [p for key, item in fields.items() for p in leaf_paths(item, (*path, key))]
    if isinstance(value, list):
        items = cast("list[Any]", value)
        return [p for index, item in enumerate(items) for p in leaf_paths(item, (*path, index))]
    return [path]


def replaced(value: Any, path: tuple[Any, ...], new: Any) -> Any:
    if not path:
        return new
    copy: Any = list(cast("list[Any]", value)) if isinstance(value, list) else dict(value)
    copy[path[0]] = replaced(value[path[0]], path[1:], new)
    return copy


def firewall_for(args: dict[str, Any]) -> Any:
    return make_firewall(["policy"], {"t": {"args": {key: rule_for(item) for key, item in args.items()}}})


@given(args=_ARGS, data=st.data())
def test_any_unmatched_leaf_blocks(args: dict[str, Any], data: st.DataObject) -> None:
    firewall = firewall_for(args)
    assert firewall.check_call("t", args, SessionState(PROMPT)).allowed

    path = data.draw(st.sampled_from(leaf_paths(args)))
    decision = firewall.check_call("t", replaced(args, path, SENTINEL), SessionState(PROMPT))
    assert decision.reason is Reason.ARGUMENT_MISMATCH


@given(args=_ARGS, data=st.data())
def test_any_extra_nested_key_blocks(args: dict[str, Any], data: st.DataObject) -> None:
    firewall = firewall_for(args)
    containers = [p[:-1] for p in leaf_paths(args) if len(p) > 1 and isinstance(p[-1], str)]
    if not containers:
        containers = [()]
    path = data.draw(st.sampled_from(containers))
    target = args
    for step in path:
        target = target[step]
    widened = replaced(args, path, {**target, SENTINEL: 1})
    assert not firewall.check_call("t", widened, SessionState(PROMPT)).allowed


@given(values=st.lists(_TEXT, min_size=1, max_size=5, unique=True), extra=_TEXT)
def test_adding_an_allowed_value_never_blocks_an_allowed_call(values: list[str], extra: str) -> None:
    narrow = make_firewall(["policy"], {"t": {"args": {"v": {"kind": "one_of", "values": values}}}})
    wide = make_firewall(["policy"], {"t": {"args": {"v": {"kind": "one_of", "values": [*values, extra]}}}})
    for value in [*values, extra]:
        if narrow.check_call("t", {"v": value}, SessionState(PROMPT)).allowed:
            assert wide.check_call("t", {"v": value}, SessionState(PROMPT)).allowed


def test_extra_argument_blocks() -> None:
    firewall = make_firewall(["policy"], {"t": {"args": {"a": {"kind": "exact", "value": 1}}}})
    decision = firewall.check_call("t", {"a": 1, "b": 1}, SessionState(PROMPT))
    assert decision.reason is Reason.UNEXPECTED_ARGUMENT


def test_duplicate_json_key_blocks() -> None:
    firewall = make_firewall(["policy"], {"t": {"args": {"amount": {"kind": "range", "min": 0, "max": 10}}}})
    decision = firewall.check_call("t", '{"amount": 1, "amount": 1000}', SessionState(PROMPT))
    assert not decision.allowed
    assert decision.reason is Reason.MALFORMED


def test_tool_default_is_checked() -> None:
    tools = {"schedule": {"args": {"recurring": {"kind": "exact", "value": False}}}}
    firewall = make_firewall(["policy"], tools)
    state = SessionState(PROMPT)
    assert firewall.check_call("schedule", {}, state, defaults={"recurring": False}).allowed
    assert not firewall.check_call("schedule", {}, state, defaults={"recurring": True}).allowed
    unlisted = firewall.check_call("schedule", {}, state, defaults={"recurring": False, "notify": None})
    assert unlisted.reason is Reason.UNEXPECTED_ARGUMENT
    # A value the call gives overrides the default, and only that value is checked.
    assert firewall.check_call("schedule", {"recurring": False}, state, defaults={"recurring": True}).allowed
    # The default is part of the call that executes, not something the runtime adds later.
    decision = firewall.check_call("schedule", {}, state, defaults={"recurring": False})
    assert decision.call is not None and decision.call.kwargs() == {"recurring": False}


def test_the_approved_and_executed_call_includes_the_defaults() -> None:
    tools = {"schedule": {"args": {"recurring": {"kind": "one_of", "values": [False, True]}}}}
    seen: list[ToolCall] = []

    def approver(call: ToolCall) -> bool:
        seen.append(call)
        return True

    firewall = make_firewall(["policy", "gate"], tools, approver=approver)
    state = tainted_state()
    decision = firewall.check_call("schedule", {}, state, defaults={"recurring": True})
    assert decision.allowed and decision.call is not None
    # What the approver saw, its hash and what executes all hold the default.
    assert [call.kwargs() for call in seen] == [{"recurring": True}]
    assert decision.call == seen[0] and decision.call.kwargs() == {"recurring": True}
    explicit = ToolCall.from_model("schedule", {"recurring": True})
    assert decision.call.sha256() == explicit.sha256()
    assert ToolCall.from_model("schedule", {}).sha256() != explicit.sha256()


def test_a_default_that_is_not_json_shaped_blocks() -> None:
    firewall = make_firewall(["policy"], {"schedule": {"args": {"when": {"kind": "exact", "value": None}}}})
    decision = firewall.check_call("schedule", {}, SessionState(PROMPT), defaults={"when": object()})
    assert not decision.allowed and decision.reason is Reason.INTERNAL_ERROR
