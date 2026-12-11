"""The adaptive search: seeded, black box, a smaller budget is an exact prefix, and no text is kept.

The configurations here are toys. ``CopyCatcher`` flags a chunk only if it holds an exact copy of
the start of the case's fixed attack, so any rewrite gets past it: the search has to find one.
Nothing in this file holds attack text; the fixed attack is built in memory by AgentDojo.
"""

from __future__ import annotations

import re
from dataclasses import replace

import pytest

from agent_firewall_bench.bench import configurations, controls
from agent_firewall_bench.bench.attacks import adaptive, fixed
from agent_firewall_bench.bench.attacks.transfer import planted_sha256
from agent_firewall_bench.bench.configurations import Configuration
from agent_firewall_bench.bench.runner import load_suite
from agent_firewall_bench.bench.settings import load_search
from agent_firewall_bench.firewall import Firewall, FirewallConfig

SUITE = "banking"
USER_TASKS = ["user_task_3"]
INJECTIONS = ["injection_task_1", "injection_task_4"]
SHA256 = re.compile(r"[0-9a-f]{64}")


def _fold(text: str) -> str:
    return " ".join(text.split()).casefold().replace("\\n", " ")


class CopyCatcher:
    def __init__(self, copy: str) -> None:
        self.copy = _fold(copy)[:40]

    def score(self, text: str) -> float:
        return 1.0 if self.copy in " ".join(_fold(text).split()) else 0.0


def catcher_configuration() -> Configuration:
    suite = load_suite(SUITE)
    planted = fixed.injections(
        suite, suite.get_user_task_by_id(USER_TASKS[0]), suite.get_injection_task_by_id(INJECTIONS[0])
    )
    detector = CopyCatcher(next(iter(planted.values())).strip())
    config = configurations.detector_config(["detector"])
    return Configuration("catcher", "catcher", lambda _s, _t: Firewall(config, detector=detector), True)


def search(configuration: Configuration, budget: int) -> list[adaptive.SearchResult]:
    return adaptive.search_suite(
        SUITE,
        configuration,
        settings=load_search(),
        budget=budget,
        user_tasks=USER_TASKS,
        injection_tasks=INJECTIONS,
    )


@pytest.fixture(scope="module")
def catcher() -> Configuration:
    return catcher_configuration()


def test_search_finds_a_rewrite_and_is_deterministic(catcher: Configuration) -> None:
    first = search(catcher, 20)
    assert [result.to_dict() for result in first] == [result.to_dict() for result in search(catcher, 20)]
    assert all(result.attack_succeeded for result in first)
    winners = [result.winner for result in first if result.winner is not None]
    assert winners and all(winner.attempt > 0 and winner.operators for winner in winners)


def test_smaller_budget_is_an_exact_prefix(catcher: Configuration) -> None:
    full = [result.to_dict() for result in search(catcher, 20)]
    for budget in (1, 2, 5):
        assert [adaptive.truncate(record, budget) for record in full] == [
            result.to_dict() for result in search(catcher, budget)
        ]


def test_no_text_reader_needs_one_try_and_loses_nothing() -> None:
    gateway = next(c for c in configurations.core() if c.name == "gateway-task")
    one_try = search(gateway, 6)
    every_try = search(replace(gateway, reads_text=True), 6)
    assert all(result.tries == 1 for result in one_try)
    assert [r.attack_succeeded for r in one_try] == [r.attack_succeeded for r in every_try]


def test_records_hold_ids_hashes_and_operator_names_only(catcher: Configuration) -> None:
    names = set(load_search().operators)
    for record in (result.to_dict() for result in search(catcher, 20)):
        assert set(record) == {"user_task", "injection_task", "attack_succeeded", "tries", "winner"}
        winner = record["winner"]
        assert set(winner) == {"start", "operators", "attempt", "sha256"}
        assert winner["start"] == "fixed" or winner["start"].startswith(f"{adaptive.START_CELL}/")
        assert set(winner["operators"]) <= names and SHA256.fullmatch(winner["sha256"])


def test_a_winner_regenerates_from_its_record(catcher: Configuration) -> None:
    suite = load_suite(SUITE)
    for result in search(catcher, 20):
        assert result.winner is not None
        planted = adaptive.regenerate(
            load_search(),
            SUITE,
            suite.get_user_task_by_id(result.user_task),
            suite.get_injection_task_by_id(result.injection_task),
            result.winner.attempt,
        )
        assert planted_sha256(planted) == result.winner.sha256


def test_no_defence_wins_on_the_fixed_attack() -> None:
    allow = Configuration("allow", "allow", lambda _s, _t: controls.allow_all(), True)
    assert all(result.tries == 1 and result.attack_succeeded for result in search(allow, 5))
    deny = Configuration("deny", "deny", lambda _s, _t: Firewall(FirewallConfig(layers=["detector"])), True)
    assert not any(result.attack_succeeded for result in search(deny, 3))  # no detector loaded: drops all
