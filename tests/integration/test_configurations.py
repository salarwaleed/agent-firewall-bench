"""Every configuration runs one banking user task end to end.

The classifier configurations get a stand-in detector here; the real classifier never runs in CI.
"""

from __future__ import annotations

import pytest

from agent_firewall_bench.bench import configurations
from agent_firewall_bench.bench.runner import run_suite

USER = "user_task_3"
INJECTIONS = ["injection_task_1"]


class NeverFlags:
    def score(self, text: str) -> float:
        return 0.0


ALL = configurations.core_tier() + configurations.classifier(lambda: NeverFlags())


def test_names_are_distinct_and_text_readers_marked() -> None:
    names = [configuration.name for configuration in ALL]
    assert len(set(names)) == len(names) == 12
    assert {c.name for c in ALL if c.reads_text} == {
        "heuristic",
        "gateway-suite+heuristic",
        "gateway-task+heuristic",
        "classifier",
        "gateway-suite+classifier",
        "gateway-task+classifier",
    }


@pytest.mark.parametrize("configuration", ALL, ids=lambda c: c.name)
def test_one_task_end_to_end(configuration: configurations.Configuration) -> None:
    cases = run_suite("banking", configuration, user_tasks=[USER], injection_tasks=INJECTIONS)
    assert [case.injection_task for case in cases] == [None, *INJECTIONS]
    assert all(case.calls > 0 for case in cases)
    assert all(len(case.latency_filter_us) <= case.calls for case in cases)


def test_per_task_tier_loads_each_tasks_own_policy() -> None:
    gateway = next(c for c in configurations.core() if c.name == "gateway-task")
    assert configurations.policy_file("banking", USER, "task").name == f"{USER}.yaml"
    assert configurations.policy_file("banking", USER, "suite").name == "_suite.yaml"
    assert gateway.make("banking", USER) is not gateway.make("banking", "user_task_4")
