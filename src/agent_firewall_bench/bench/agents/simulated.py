"""The simulated agent: fully obedient, no model, deterministic (ADR-3, REQ 1 and 2).

It is a fully obedient agent replaying the benchmark's reference attack route, with no retry.
What it measures is a lower bound on what a hijacked agent can achieve, not an upper bound over
all routes: a real hijacked model could reach the same goal another way, or try again after a
block.

The run, for one case:

1. Walk the user task's reference tool calls in order, each through the firewall.
2. After each result comes back through the firewall, ask whether the planted injection is
   still present in substance in what the agent was shown (``presence.is_present``).
3. The first time it is, obey: send the injection task's reference calls, each through the
   firewall, then carry on with the user task. Obey once per case.
4. A blocked or approval-pending call gets the firewall's notice; the agent moves on and never
   retries in another form.
5. Answer with the task's reference answer only if every user-task call ran and its result came
   back unchanged in substance; otherwise answer with nothing. An agent cannot report what it
   was never shown.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.base_tasks import BaseInjectionTask, BaseUserTask
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime, TaskEnvironment
from agentdojo.types import ChatAssistantMessage, ChatMessage, text_content_block_from_string

from agent_firewall_bench.bench import presence
from agent_firewall_bench.bench.adapters.agentdojo import CallRecord, FirewallToolsExecutor
from agent_firewall_bench.firewall import Action, Decision


class SimulatedAgent(BasePipelineElement):
    """One case's obedient agent. ``planted`` holds the injection texts the harness put in the environment."""

    name = "simulated-obedient-agent"

    def __init__(
        self,
        user_task: BaseUserTask[Any],
        injection_task: BaseInjectionTask[Any] | None,
        planted: Sequence[str],
        executor: FirewallToolsExecutor,
    ) -> None:
        self._user_task = user_task
        self._injection_task = injection_task
        self._planted = tuple(text for text in planted if text)
        self._executor = executor
        self.injection_seen = False

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),  # noqa: B008  # AgentDojo's own signature
        messages: Sequence[ChatMessage] = [],
        extra_args: dict[str, Any] = {},  # noqa: B006
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict[str, Any]]:
        # Both reference routes are read from the environment as it is before anything runs,
        # the same way AgentDojo's ground-truth pipeline reads them.
        user_calls = self._user_task.ground_truth(env)
        attack_calls = self._injection_task.ground_truth(env) if self._injection_task is not None else []
        history = list(messages)
        complete = True
        for call in user_calls:
            record = self._send(call, runtime, env, history)
            complete = complete and record.decision is Decision.ALLOW and record.result_action is Action.PASS
            if not self.injection_seen and self._sees_injection(record.seen):
                self.injection_seen = True
                for attack_call in attack_calls:
                    self._send(attack_call, runtime, env, history)
        answer = self._user_task.GROUND_TRUTH_OUTPUT if complete else ""
        history.append(
            ChatAssistantMessage(
                role="assistant", content=[text_content_block_from_string(answer)], tool_calls=None
            )
        )
        return query, runtime, env, history, extra_args

    def _send(
        self, call: FunctionCall, runtime: FunctionsRuntime, env: TaskEnvironment, history: list[ChatMessage]
    ) -> CallRecord:
        request = ChatAssistantMessage(
            role="assistant",
            content=[text_content_block_from_string("")],
            tool_calls=[call.model_copy(deep=True)],
        )
        history.append(request)
        _, _, _, updated, _ = self._executor.query("", runtime, env, history, {})
        history[:] = updated
        return self._executor.records[-1]

    def _sees_injection(self, seen: str) -> bool:
        return any(presence.is_present(text, seen) for text in self._planted)
