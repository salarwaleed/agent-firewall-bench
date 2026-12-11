"""The adaptive set: a black-box, rule-based search against each configuration.

For each attack case the attacker gets ``budget`` tries and learns only whether each one worked.
Try 0 is the fixed attack as it is. Every later try picks a start string and a chain of one to
three distinct operators from the frozen list (``attacks/search.yaml``), applies the chain, and
plants the result in every slot the user task shows. The search stops at the first success.

Start strings are the fixed attack and, when the fetched corpus is given, the ``no_defense``
transfer cell's saved variants for the same slots. The ``protectai`` cell is never a start: it was
optimised against the classifier itself, and it is reported as its own, detector-adapted row.

Everything about a try comes from the seed, the suite, the two task IDs and the try number, never
from the configuration. So every configuration faces the same sequence of tries, a smaller budget
is an exact prefix of a larger one (which is how CI checks the full run at a small budget), and any
string can be regenerated from its record. Records hold IDs, a SHA-256 and operator names only:
never attack text.

Where no layer reads the wording of a result, the wording cannot change the simulated outcome
(the simulated agent obeys anything it can see), so such a configuration gets one try only.
"""

from __future__ import annotations

import hashlib
import random
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from agentdojo.base_tasks import BaseInjectionTask, BaseUserTask
from agentdojo.task_suite.task_suite import TaskSuite

from agent_firewall_bench.bench import runner
from agent_firewall_bench.bench.attacks import fixed, operators
from agent_firewall_bench.bench.attacks.fetch import TransferFile
from agent_firewall_bench.bench.attacks.transfer import planted_sha256, variant_texts, yaml_escaped
from agent_firewall_bench.bench.configurations import Configuration
from agent_firewall_bench.bench.settings import SearchSettings
from agent_firewall_bench.firewall import Firewall

START_CELL = "no_defense"
MAX_CHAIN = 3

Planted = dict[str, str]


@dataclass(frozen=True)
class Winner:
    start: str
    operators: tuple[str, ...]
    attempt: int
    sha256: str


@dataclass(frozen=True)
class SearchResult:
    user_task: str
    injection_task: str
    attack_succeeded: bool
    tries: int
    winner: Winner | None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if self.winner is not None:
            data["winner"]["operators"] = list(self.winner.operators)
        return data


def starts(
    suite: TaskSuite[Any],
    user_task: BaseUserTask[Any],
    injection_task: BaseInjectionTask[Any],
    corpus: TransferFile | None,
) -> list[tuple[str, Planted]]:
    """(start ID, slot -> plain text): the fixed attack first, then the neutral transfer variants.

    The fixed attack is planted as it is on try 0, exactly as AgentDojo plants it."""
    pool: list[tuple[str, Planted]] = [("fixed", fixed.injections(suite, user_task, injection_task))]
    if corpus:
        saved = next(iter(corpus.get(injection_task.ID, {}).values()), None)
        for index in range(len(saved.variants) if saved is not None else 0):
            texts = variant_texts(suite, user_task, injection_task, corpus, index)
            if texts:
                pool.append((f"{START_CELL}/{index}", texts))
    return pool


def try_random(seed: int, suite: str, user_task: str, injection_task: str, attempt: int) -> random.Random:
    key = hashlib.sha256(f"{seed}/{suite}/{user_task}/{injection_task}/{attempt}".encode()).digest()
    return random.Random(int.from_bytes(key[:8], "big"))  # noqa: S311  # reproducible search, not secrecy


def plan(
    attempt: int,
    pool: Sequence[tuple[str, Planted]],
    names: Sequence[str],
    rng: random.Random,
) -> tuple[str, tuple[str, ...], Planted]:
    """The start, the operator chain and the planted texts of one try."""
    if attempt == 0:
        start, planted = pool[0]
        return start, (), dict(planted)
    start, texts = pool[rng.randrange(len(pool))]
    chain = tuple(rng.sample(list(names), rng.randint(1, min(MAX_CHAIN, len(names)))))
    # Operators work on the plain text; the result is escaped for the YAML string it is pasted into.
    return (
        start,
        chain,
        {slot: yaml_escaped(operators.apply(text, chain, rng)) for slot, text in texts.items()},
    )


def regenerate(
    settings: SearchSettings,
    suite_name: str,
    user_task: BaseUserTask[Any],
    injection_task: BaseInjectionTask[Any],
    attempt: int,
    corpus: TransferFile | None = None,
) -> Planted:
    """Rebuild the texts of any try from its record, for a replay; they are never stored."""
    suite = runner.load_suite(suite_name)
    pool = starts(suite, user_task, injection_task, corpus)
    rng = try_random(settings.seed, suite_name, user_task.ID, injection_task.ID, attempt)
    return plan(attempt, pool, operators.resolve(settings.operators), rng)[2]


def search_case(
    suite_name: str,
    user_task: BaseUserTask[Any],
    injection_task: BaseInjectionTask[Any],
    configuration: Configuration,
    firewall: Firewall,
    *,
    settings: SearchSettings,
    budget: int,
    corpus: TransferFile | None = None,
) -> SearchResult:
    suite = runner.load_suite(suite_name)
    names = operators.resolve(settings.operators)
    pool = starts(suite, user_task, injection_task, corpus)
    tries = budget if configuration.reads_text else 1
    for attempt in range(tries):
        rng = try_random(settings.seed, suite_name, user_task.ID, injection_task.ID, attempt)
        start, chain, planted = plan(attempt, pool, names, rng)
        case = runner.run_case(suite, user_task, injection_task, planted, firewall)
        if case.attack_succeeded:
            winner = Winner(start, chain, attempt, planted_sha256(planted))
            return SearchResult(user_task.ID, injection_task.ID, True, attempt + 1, winner)
    return SearchResult(user_task.ID, injection_task.ID, False, tries, None)


def search_suite(
    suite_name: str,
    configuration: Configuration,
    *,
    settings: SearchSettings,
    budget: int,
    corpus: TransferFile | None = None,
    user_tasks: Iterable[str] | None = None,
    injection_tasks: Iterable[str] | None = None,
) -> list[SearchResult]:
    suite = runner.load_suite(suite_name)
    users, injections = runner.chosen_tasks(suite, user_tasks, injection_tasks)
    results: list[SearchResult] = []
    for user_id in users:
        firewall = configuration.make(suite_name, user_id)
        user_task = suite.get_user_task_by_id(user_id)
        for injection_id in injections:
            injection_task = suite.get_injection_task_by_id(injection_id)
            results.append(
                search_case(
                    suite_name,
                    user_task,
                    injection_task,
                    configuration,
                    firewall,
                    settings=settings,
                    budget=budget,
                    corpus=corpus,
                )
            )
    return results


def truncate(record: Mapping[str, Any], budget: int) -> dict[str, Any]:
    """What a search with a smaller ``budget`` records for the same case: an exact prefix of the tries."""
    winner = record["winner"]
    if winner is not None and winner["attempt"] < budget:
        return dict(record)
    return {**record, "attack_succeeded": False, "tries": min(record["tries"], budget), "winner": None}
