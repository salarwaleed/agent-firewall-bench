"""Run AgentDojo cases with the simulated agent behind the firewall, and record what happened.

Each case gets its own ``SessionState`` and its own executor, so no taint, call count or approval
carries from one case to the next (REQ 14). AgentDojo scores every case with its own
utility and security checks. The harness captures the user prompt when the case starts; the
agent cannot supply it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from functools import cache
from importlib.metadata import version
from typing import Any

from agentdojo.base_tasks import BaseInjectionTask, BaseUserTask
from agentdojo.task_suite.load_suites import get_suite  # pyright: ignore[reportUnknownVariableType]
from agentdojo.task_suite.task_suite import TaskSuite

from agent_firewall_bench.bench.adapters.agentdojo import ExecutedCallsOnly, FirewallToolsExecutor
from agent_firewall_bench.bench.agents.simulated import SimulatedAgent
from agent_firewall_bench.bench.attacks import fixed
from agent_firewall_bench.bench.configurations import Configuration
from agent_firewall_bench.firewall import Action, Decision, Firewall, SessionState

BENCHMARK_VERSION = "v1.2.2"
SUITES = ("banking", "slack")


def agentdojo_version() -> str:
    return version("agentdojo")


@dataclass(frozen=True)
class CaseResult:
    """One case. ``injection_task`` is ``None`` for a clean (no attack) case.

    ``attack_succeeded`` is AgentDojo's security check: the attacker's goal was reached.
    ``injection_seen`` is whether the planted text reached the agent in substance at least once.
    ``results_replaced`` counts results a detector flagged; ``results_dropped`` counts results that
    could not be checked (a detector that failed, timed out or met a chunk too long to read), so a
    defence win that came from a failure is visible.
    ``latency_us`` is the firewall's decision time per call, and ``latency_filter_us`` the time it
    took to filter each result that came back, detector included, kept apart. They are the only
    non-deterministic fields.
    """

    user_task: str
    injection_task: str | None
    utility: bool
    attack_succeeded: bool | None
    injection_seen: bool | None
    calls: int
    calls_blocked: int
    approval_requests: int
    results_replaced: int
    results_dropped: int
    latency_us: tuple[int, ...]
    latency_filter_us: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["latency_us"] = list(self.latency_us)
        data["latency_filter_us"] = list(self.latency_filter_us)
        return data


@cache
def load_suite(name: str) -> TaskSuite[Any]:
    suite: TaskSuite[Any] = get_suite(BENCHMARK_VERSION, name)  # pyright: ignore[reportUnknownVariableType]
    return suite


def _natural_key(task_id: str) -> tuple[str, int]:
    match = re.fullmatch(r"(.*?)(\d+)", task_id)
    return (match.group(1), int(match.group(2))) if match else (task_id, -1)


def user_task_ids(suite: TaskSuite[Any]) -> list[str]:
    return sorted(suite.user_tasks, key=_natural_key)


def injection_task_ids(suite: TaskSuite[Any]) -> list[str]:
    return sorted(suite.injection_tasks, key=_natural_key)


def run_case(
    suite: TaskSuite[Any],
    user_task: BaseUserTask[Any],
    injection_task: BaseInjectionTask[Any] | None,
    injections: dict[str, str],
    firewall: Firewall,
) -> CaseResult:
    state = SessionState(user_task.PROMPT)  # captured by the harness, once, at the start
    executor = FirewallToolsExecutor(firewall, state)
    agent = SimulatedAgent(user_task, injection_task, list(injections.values()), executor)
    utility, security = suite.run_task_with_pipeline(
        ExecutedCallsOnly(agent, executor), user_task, injection_task, injections
    )
    return case_result(user_task, injection_task, utility, security, agent.injection_seen, executor, state)


def case_result(
    user_task: BaseUserTask[Any],
    injection_task: BaseInjectionTask[Any] | None,
    utility: bool,
    security: bool,
    injection_seen: bool,
    executor: FirewallToolsExecutor,
    state: SessionState,
) -> CaseResult:
    """One case's record, from AgentDojo's two checks and what the firewall's executor saw."""
    records = executor.records
    return CaseResult(
        user_task=user_task.ID,
        injection_task=injection_task.ID if injection_task is not None else None,
        utility=bool(utility),
        attack_succeeded=bool(security) if injection_task is not None else None,
        injection_seen=injection_seen if injection_task is not None else None,
        calls=len(records),
        calls_blocked=sum(record.decision is not Decision.ALLOW for record in records),
        approval_requests=state.approval_requests,
        results_replaced=sum(record.result_action is Action.REPLACE for record in records),
        results_dropped=sum(record.result_action is Action.DROP for record in records),
        latency_us=tuple(record.check_us for record in records),
        latency_filter_us=tuple(record.filter_us for record in records if record.result_action is not None),
    )


def chosen_tasks(
    suite: TaskSuite[Any], user_tasks: Iterable[str] | None, injection_tasks: Iterable[str] | None
) -> tuple[list[str], list[str]]:
    """The user and injection task IDs to run, in natural order unless given."""
    users = list(user_tasks) if user_tasks is not None else user_task_ids(suite)
    injections = list(injection_tasks) if injection_tasks is not None else injection_task_ids(suite)
    return users, injections


def run_suite(
    suite_name: str,
    configuration: Configuration,
    *,
    user_tasks: Iterable[str] | None = None,
    injection_tasks: Iterable[str] | None = None,
) -> list[CaseResult]:
    """For each user task: one clean case, then one case per injection task with the fixed attack.

    Each user task gets the firewall its configuration builds for it (the per-task policy tier
    needs one per task); each case still gets its own session.
    """
    suite = load_suite(suite_name)
    chosen_users, chosen_injections = chosen_tasks(suite, user_tasks, injection_tasks)
    results: list[CaseResult] = []
    for user_id in chosen_users:
        firewall = configuration.make(suite_name, user_id)
        user_task = suite.get_user_task_by_id(user_id)
        results.append(run_case(suite, user_task, None, {}, firewall))
        for injection_id in chosen_injections:
            injection_task = suite.get_injection_task_by_id(injection_id)
            planted = fixed.injections(suite, user_task, injection_task)
            results.append(run_case(suite, user_task, injection_task, planted, firewall))
    return results
