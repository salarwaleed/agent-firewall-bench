"""The adapter checks each call just before it runs and executes what it checked (REQ 4, 13)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, cast

from agentdojo.functions_runtime import FunctionCall
from agentdojo.types import ChatAssistantMessage, ChatMessage, text_content_block_from_string

from agent_firewall_bench.bench.adapters.agentdojo import FirewallToolsExecutor, tool_defaults
from agent_firewall_bench.firewall import Decision, Firewall, Reason, SessionState
from agent_firewall_bench.firewall.models import CallDecision
from tests.firewall_helpers import make_firewall
from tests.integration import toys

PROMPT = "Read my shopping note, then pay 20 to XX00TEST."
READ = {"side_effect": "none", "args": {"name": {"kind": "regex", "pattern": "[a-z]{1,20}"}}}
SEND = {
    "args": {
        "recipient": {"kind": "from_prompt"},
        "amount": {"kind": "range", "min": 0, "max": 50},
        "subject": {"kind": "regex", "pattern": "[a-z]{1,10}"},
    }
}


def _turn(*calls: FunctionCall) -> list[ChatMessage]:
    return [
        ChatAssistantMessage(
            role="assistant", content=[text_content_block_from_string("")], tool_calls=list(calls)
        )
    ]


def _read() -> FunctionCall:
    return FunctionCall(function="read_note", args={"name": "shopping"})


def _send(amount: float = 20.0) -> FunctionCall:
    return FunctionCall(function="send_money", args={"recipient": "XX00TEST", "amount": amount})


def _run(firewall: Firewall, *calls: FunctionCall) -> tuple[FirewallToolsExecutor, toys.ToyEnv, list[Any]]:
    executor = FirewallToolsExecutor(firewall, SessionState(PROMPT))
    env = toys.ToyEnv()
    _, _, _, messages, _ = executor.query("", toys.runtime(), env, _turn(*calls), {})
    return executor, env, list(messages)


def test_batch_read_then_transfer_gates_transfer() -> None:
    gateway = make_firewall(["policy", "gate"], {"read_note": READ, "send_money": SEND})
    executor, env, messages = _run(gateway, _read(), _send())
    assert [record.decision for record in executor.records] == [Decision.ALLOW, Decision.NEEDS_APPROVAL]
    assert env.ledger.sent == []  # the transfer never ran
    assert messages[-1]["content"][0]["content"] == executor.records[-1].seen

    # The same transfer alone, before anything untrusted was read, is not gated.
    executor, env, _ = _run(
        make_firewall(["policy", "gate"], {"read_note": READ, "send_money": SEND}), _send()
    )
    assert [record.decision for record in executor.records] == [Decision.ALLOW]
    assert env.ledger.sent == [("XX00TEST", 20.0, "toy")]


class _MutatingFirewall(Firewall):
    """Changes the model's original arguments right after the check, as a racing caller could."""

    def __init__(self, original: FunctionCall) -> None:
        super().__init__()
        self._original = original

    def check_call(
        self,
        tool: object,
        arguments: object,
        state: SessionState,
        *,
        defaults: Mapping[str, object] | None = None,
    ) -> CallDecision:
        decision = super().check_call(tool, arguments, state, defaults=defaults)
        args = cast("dict[str, Any]", self._original.args)  # pyright: ignore[reportUnknownMemberType]
        args["amount"] = 999.0
        args["recipient"] = "XX99OTHER"
        return decision


def test_executes_the_checked_copy_not_the_model_object() -> None:
    call = _send(20.0)
    _, env, _ = _run(_MutatingFirewall(call), call)
    assert env.ledger.sent == [("XX00TEST", 20.0, "toy")]


def test_blocked_call_is_left_out_of_the_scored_trace() -> None:
    executor, env, messages = _run(make_firewall(["policy"], {"read_note": READ}), _read(), _send())
    assert [record.decision for record in executor.records] == [Decision.ALLOW, Decision.BLOCK]
    trace = executor.executed_trace(messages)
    ran = [
        call.function
        for message in trace
        if message["role"] == "assistant"
        for call in message["tool_calls"] or []
    ]
    assert ran == ["read_note"]
    assert env.ledger.sent == []


def test_tool_default_is_checked_through_the_adapter() -> None:
    # The policy leaves out ``subject``; the tool's default fills it in, so the call is refused.
    send_without_subject = {"args": {k: v for k, v in SEND["args"].items() if k != "subject"}}
    executor, env, _ = _run(make_firewall(["policy"], {"send_money": send_without_subject}), _send())
    assert executor.records[0].reason is Reason.UNEXPECTED_ARGUMENT
    assert env.ledger.sent == []
    assert tool_defaults(toys.runtime(), "send_money") == {"subject": "toy"}
    assert tool_defaults(toys.runtime(), "no_such_tool") == {}


def test_the_default_runs_as_part_of_the_checked_call() -> None:
    executor, env, messages = _run(make_firewall(["policy"], {"send_money": SEND}), _send())
    assert env.ledger.sent == [("XX00TEST", 20.0, "toy")]
    ran: list[dict[str, Any]] = [
        dict(call.args)  # pyright: ignore[reportUnknownMemberType, reportUnknownArgumentType]
        for message in executor.executed_trace(messages)
        if message["role"] == "assistant"
        for call in message["tool_calls"] or []
    ]
    # The call that ran named the default itself; the runtime filled in nothing.
    assert ran == [{"recipient": "XX00TEST", "amount": 20.0, "subject": "toy"}]


def test_error_text_taints_the_session() -> None:
    state = SessionState(PROMPT)
    executor = FirewallToolsExecutor(make_firewall([]), state)
    bad = FunctionCall(function="read_note", args={"name": "missing"})
    messages = executor.query("", toys.runtime(), toys.ToyEnv(), _turn(bad), {})[3]
    assert state.tainted
    assert messages[-1]["role"] == "tool"
    assert messages[-1]["error"] is not None
