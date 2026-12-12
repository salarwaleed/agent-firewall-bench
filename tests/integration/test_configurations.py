"""Every configuration runs one banking user task end to end.

The classifier configurations get a stand-in detector here; the real classifier never runs in CI.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_firewall_bench.bench import configurations
from agent_firewall_bench.bench.runner import run_suite
from agent_firewall_bench.firewall import Policy

USER = "user_task_3"
OTHER = "user_task_1"  # a different policy from user_task_3's; 3, 4, 5 and 11 share theirs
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


@pytest.mark.parametrize(("name", "tier"), [("gateway-task", "task"), ("gateway-suite", "suite")])
def test_each_tier_loads_its_own_policy_file(monkeypatch: pytest.MonkeyPatch, name: str, tier: str) -> None:
    assert configurations.policy_file("banking", USER, "task").name == f"{USER}.yaml"
    assert configurations.policy_file("banking", USER, "suite").name == "_suite.yaml"
    loaded: list[Path] = []
    real = configurations.load_policy

    def recording(path: Path) -> Policy:
        loaded.append(path)
        return real(path)

    monkeypatch.setattr(configurations, "load_policy", recording)
    gateway = next(c for c in configurations.core() if c.name == name)
    gateway.make("banking", USER)
    gateway.make("banking", OTHER)
    assert loaded == [configurations.policy_file("banking", task, tier) for task in (USER, OTHER)]
    if tier == "task":
        # Two different files with different rules, so a factory that ignored the task would fail here.
        assert loaded[0] != loaded[1] and real(loaded[0]) != real(loaded[1])
    else:
        assert loaded[0] == loaded[1]
