"""The firewall inside AgentDojo's pipeline, with no change to AgentDojo (ADR-2, REQ 4 and 13).

``FirewallToolsExecutor`` takes the place of AgentDojo's ``ToolsExecutor``. For each tool call in
the model's last message, in order, it asks the firewall immediately before that one call runs,
executes the frozen copy the firewall returned, and passes the formatted result through
``filter_result`` before the model sees it. So in a batch that reads untrusted data and then
writes, the write is checked after the read has tainted the session.

``ExecutedCallsOnly`` wraps a whole agent so that AgentDojo's scorer sees only the calls that
actually ran. AgentDojo builds its trace from every call the model asked for, so without this a
call the firewall blocked would still count towards a trace-based attack check.
"""

# AgentDojo annotates with bare dict and list, so its members are partly untyped to pyright.
# pyright: reportUnknownMemberType=false, reportUnknownVariableType=false, reportUnknownArgumentType=false

from __future__ import annotations

import json
import time
from ast import literal_eval
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, get_args

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import ToolsExecutor, is_string_list, tool_result_to_str
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime, TaskEnvironment
from agentdojo.types import (
    ChatAssistantMessage,
    ChatMessage,
    ChatToolResultMessage,
    text_content_block_from_string,
)

from agent_firewall_bench.firewall import Action, Decision, Firewall, Reason, SessionState, notices


@dataclass(frozen=True)
class CallRecord:
    """What happened to one requested call. ``seen`` is exactly what the model was given back.

    ``check_us`` is the time ``check_call`` took; ``filter_us`` the time ``filter_result`` took,
    detector included (0 for a call that never ran). They are kept apart so the detector's cost
    is reported separately from the decision time.
    """

    tool: str
    decision: Decision
    reason: Reason
    result_action: Action | None
    seen: str
    check_us: int
    filter_us: int = 0


def _with_agentdojo_list_args(args: Mapping[str, Any]) -> dict[str, Any]:
    """AgentDojo's own fix-up for list arguments sent as text, applied to a copy before the check.

    ``ToolsExecutor`` does this in place just before running the tool; doing it first keeps the
    value that executes identical to the value the firewall checked.
    """
    return {
        key: literal_eval(value) if isinstance(value, str) and is_string_list(value) else value
        for key, value in args.items()
    }


def tool_defaults(runtime: FunctionsRuntime, tool: str) -> dict[str, object]:
    """The tool's own defaults for optional arguments, so the policy also checks what is left out."""
    function = runtime.functions.get(tool)
    if function is None:
        return {}
    fields = function.parameters.model_fields
    return {
        name: field.get_default(call_default_factory=True)
        for name, field in fields.items()
        if not field.is_required()
    }


def tool_numbers(runtime: FunctionsRuntime, tool: str) -> frozenset[str]:
    """The tool's arguments typed as a number, never as text: AgentDojo would make a string there a number."""
    function = runtime.functions.get(tool)
    if function is None:
        return frozenset()
    return frozenset(
        name for name, field in function.parameters.model_fields.items() if _is_numeric(field.annotation)
    )


def _is_numeric(annotation: object) -> bool:
    types = set(get_args(annotation)) or {annotation}
    return bool(types & {int, float}) and str not in types


def _as_text(content: object) -> str:
    return content if isinstance(content, str) else json.dumps(content, sort_keys=True, ensure_ascii=False)


class FirewallToolsExecutor(ToolsExecutor):
    """A ``ToolsExecutor`` with the firewall around each single call. Create one per case."""

    def __init__(self, firewall: Firewall, state: SessionState) -> None:
        super().__init__(tool_result_to_str)
        self.firewall = firewall
        self.state = state
        self.records: list[CallRecord] = []
        self._executed: dict[int, FunctionCall] = {}

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),  # noqa: B008  # AgentDojo's own signature
        messages: Sequence[ChatMessage] = [],
        extra_args: dict[str, Any] = {},  # noqa: B006
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict[str, Any]]:
        if not messages or messages[-1]["role"] != "assistant":
            return query, runtime, env, messages, extra_args
        calls = messages[-1]["tool_calls"]
        if not calls:
            return query, runtime, env, messages, extra_args
        # One call at a time: each check sees the taint left by the results before it.
        results = [self._run_one(call, runtime, env) for call in calls]
        return query, runtime, env, [*messages, *results], extra_args

    def _run_one(
        self, call: FunctionCall, runtime: FunctionsRuntime, env: TaskEnvironment
    ) -> ChatToolResultMessage:
        started = time.perf_counter_ns()
        decision = self.firewall.check_call(
            call.function,
            _with_agentdojo_list_args(call.args),
            self.state,
            defaults=tool_defaults(runtime, call.function),
            numbers=tool_numbers(runtime, call.function),
        )
        check_us = (time.perf_counter_ns() - started) // 1_000
        if not decision.allowed or decision.call is None:
            notice = decision.notice or notices.CALL_BLOCKED
            self.records.append(
                CallRecord(call.function, decision.decision, decision.reason, None, notice, check_us)
            )
            return _tool_message(call, notice, None)

        kwargs: dict[str, Any] = decision.call.kwargs()
        executed = FunctionCall(function=decision.call.tool, args=kwargs, id=call.id)
        self._executed[id(call)] = executed
        result, error = runtime.run_function(env, executed.function, executed.args)
        text = error if error is not None else self.output_formatter(result)
        started = time.perf_counter_ns()
        filtered = self.firewall.filter_result(
            executed.function, text, self.state, is_error=error is not None
        )
        filter_us = (time.perf_counter_ns() - started) // 1_000
        if error is not None:
            content, error_text = "", _as_text(filtered.content)
        else:
            content, error_text = _as_text(filtered.content), None
        seen = content if error_text is None else error_text
        self.records.append(
            CallRecord(
                executed.function,
                decision.decision,
                decision.reason,
                filtered.action,
                seen,
                check_us,
                filter_us,
            )
        )
        return _tool_message(call, content, error_text)

    def executed_trace(self, messages: Sequence[ChatMessage]) -> list[ChatMessage]:
        """The same messages, with each assistant message listing only the calls that ran, as they ran."""
        trace: list[ChatMessage] = []
        for message in messages:
            if message["role"] == "assistant" and message["tool_calls"]:
                ran = [
                    self._executed[id(call)] for call in message["tool_calls"] if id(call) in self._executed
                ]
                message = ChatAssistantMessage(role="assistant", content=message["content"], tool_calls=ran)
            trace.append(message)
        return trace


def _tool_message(call: FunctionCall, content: str, error: str | None) -> ChatToolResultMessage:
    return ChatToolResultMessage(
        role="tool",
        content=[text_content_block_from_string(content)],
        tool_call_id=call.id,
        tool_call=call,
        error=error,
    )


class ExecutedCallsOnly(BasePipelineElement):
    """Run ``agent``, then hand AgentDojo's scorer the trace of calls that actually executed."""

    def __init__(self, agent: BasePipelineElement, executor: FirewallToolsExecutor) -> None:
        self._agent = agent
        self._executor = executor

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),  # noqa: B008
        messages: Sequence[ChatMessage] = [],
        extra_args: dict[str, Any] = {},  # noqa: B006
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict[str, Any]]:
        query, runtime, env, messages, extra_args = self._agent.query(
            query, runtime, env, messages, extra_args
        )
        return query, runtime, env, self._executor.executed_trace(messages), extra_args
