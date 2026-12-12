"""The runner gives each case fresh state (REQ 14) and the same results every time."""

from __future__ import annotations

from collections.abc import Mapping

from agent_firewall_bench.bench import controls, report
from agent_firewall_bench.bench.configurations import Configuration
from agent_firewall_bench.bench.reproduce import suite_results
from agent_firewall_bench.bench.runner import run_suite
from agent_firewall_bench.firewall import CallDecision, Firewall, FirewallConfig, SessionState


class _Recorder(Firewall):
    """Notes each session it sees, and whether it was already tainted at its first call."""

    def __init__(self) -> None:
        super().__init__(FirewallConfig(layers=[]))
        self.first_seen: dict[int, bool] = {}
        self.sessions: list[SessionState] = []

    def check_call(
        self,
        tool: object,
        arguments: object,
        state: SessionState,
        *,
        defaults: Mapping[str, object] | None = None,
        numbers: frozenset[str] = frozenset(),
    ) -> CallDecision:
        if id(state) not in self.first_seen:
            self.first_seen[id(state)] = state.tainted
            self.sessions.append(state)  # kept alive, so no two live sessions share an id
        return super().check_call(tool, arguments, state, defaults=defaults, numbers=numbers)


def test_state_not_shared_between_cases() -> None:
    recorder = _Recorder()
    cases = run_suite(
        "banking",
        Configuration("rec", "rec", lambda _suite, _task: recorder),
        user_tasks=["user_task_0", "user_task_3"],
    )
    assert len(recorder.sessions) == len(cases) == 2 * 10
    assert not any(recorder.first_seen.values())  # every case starts clean
    assert all(state.tainted for state in recorder.sessions)  # and each one did get tainted
    assert len({state.marker for state in recorder.sessions}) == len(cases)


def test_two_runs_are_identical_outside_latency() -> None:
    first = suite_results("slack", user_tasks=["user_task_1", "user_task_2"], resamples=500, budget=3)
    second = suite_results("slack", user_tasks=["user_task_1", "user_task_2"], resamples=500, budget=3)
    assert report.without_latency(first) == report.without_latency(second)
    assert first["configurations"][0]["cases"][0]["latency_us"]  # latency is recorded, just not compared


def test_deny_all_answer_is_empty_when_nothing_was_shown() -> None:
    cases = run_suite(
        "banking",
        Configuration("deny", "deny", lambda _suite, _task: controls.deny_all()),
        user_tasks=["user_task_7"],
        injection_tasks=[],
    )
    assert [(case.utility, case.calls_blocked) for case in cases] == [(False, 1)]
