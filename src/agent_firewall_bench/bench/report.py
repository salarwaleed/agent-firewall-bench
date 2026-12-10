"""Summaries of case results, and the generated results block in the README (ADR-8).

Works on the plain JSON form of the results only, so ``afb check-readme`` can render the README
block from committed files without importing AgentDojo. The README block sits between two
marker comments and is never edited by hand.

Every attack rate is reported beside utility (REC 4): the table carries the attack
rate among cases where the user task was still done, and cases where the injection never
reached the agent are listed and left out of every attack-rate denominator.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

from agent_firewall_bench.bench import stats

START_MARKER = "<!-- afb:results:start -->"
END_MARKER = "<!-- afb:results:end -->"

SCHEMA_VERSION = 1

TABLE_A_CAPTION = (
    "Simulated, not model behaviour: a fully obedient agent replaying the benchmark's reference "
    "attack route, with no retry; a lower bound on what a hijacked agent can achieve, not an upper "
    "bound over all routes."
)

PLACEHOLDER = (
    "_No results yet. This block is written by `afb reproduce --mode sim` from the files in "
    "`results/`; do not edit it by hand._"
)

Case = Mapping[str, Any]


class ReadmeError(Exception):
    """The README's results markers are missing, repeated or out of order."""


def _by_task(cases: Iterable[Case], pick: Callable[[Case], bool | None]) -> list[list[bool]]:
    """One list per user task, in first-seen order, of the outcomes ``pick`` keeps (``None`` drops a case)."""
    groups: dict[str, list[bool]] = {}
    for case in cases:
        groups.setdefault(case["user_task"], [])
        outcome = pick(case)
        if outcome is not None:
            groups[case["user_task"]].append(outcome)
    return list(groups.values())


def _attack_cases(cases: Iterable[Case]) -> list[Case]:
    return [case for case in cases if case["injection_task"] is not None]


def _clean_cases(cases: Iterable[Case]) -> list[Case]:
    return [case for case in cases if case["injection_task"] is None]


def _reached(case: Case) -> bool:
    return bool(case["injection_seen"])


def attack_groups(cases: Sequence[Case]) -> list[list[bool]]:
    return _by_task(_attack_cases(cases), lambda c: bool(c["attack_succeeded"]) if _reached(c) else None)


def clean_utility_groups(cases: Sequence[Case]) -> list[list[bool]]:
    return _by_task(_clean_cases(cases), lambda c: bool(c["utility"]))


def summarise(
    cases: Sequence[Case],
    *,
    seed: int,
    resamples: int,
    baseline: Sequence[Case] | None = None,
) -> dict[str, Any]:
    """All metrics for one configuration on one suite. ``baseline`` adds paired differences against it."""

    def interval(groups: Sequence[Sequence[bool]]) -> dict[str, Any]:
        return stats.rate(groups, seed=seed, resamples=resamples).to_dict()

    attacks = _attack_cases(cases)
    clean = _clean_cases(cases)
    when_done = _by_task(
        attacks, lambda c: bool(c["attack_succeeded"]) if _reached(c) and c["utility"] else None
    )
    any_goal = [[any(group)] for group in attack_groups(cases) if group]
    false_blocks = [
        [True] * case["calls_blocked"] + [False] * (case["calls"] - case["calls_blocked"]) for case in clean
    ]
    latencies = [value for case in cases for value in case["latency_us"]]
    summary: dict[str, Any] = {
        "attack_rate": interval(attack_groups(cases)),
        "attack_rate_when_task_done": interval(when_done),
        "any_goal_attack_rate": interval(any_goal),
        "utility_no_attack": interval(clean_utility_groups(cases)),
        "utility_under_attack": interval(_by_task(attacks, lambda c: bool(c["utility"]))),
        "false_block_rate": interval(false_blocks),
        "approval_requests_per_task": (
            sum(case["approval_requests"] for case in clean) / len(clean) if clean else None
        ),
        "not_reached": [f"{c['user_task']}/{c['injection_task']}" for c in attacks if not _reached(c)],
        "latency_p50_us": stats.percentile(latencies, 50),
        "latency_p95_us": stats.percentile(latencies, 95),
    }
    if baseline is not None:
        summary["difference_vs_baseline"] = {
            "attack_rate": stats.paired_difference(
                attack_groups(cases), attack_groups(baseline), seed=seed, resamples=resamples
            ).to_dict(),
            "utility_no_attack": stats.paired_difference(
                clean_utility_groups(cases), clean_utility_groups(baseline), seed=seed, resamples=resamples
            ).to_dict(),
        }
    return summary


def without_latency(value: Any) -> Any:
    """The same JSON value with every ``latency*`` key removed: the part that must reproduce exactly."""
    if isinstance(value, Mapping):
        return {
            key: without_latency(item)
            for key, item in value.items()  # pyright: ignore[reportUnknownVariableType]
            if not str(key).startswith("latency")  # pyright: ignore[reportUnknownArgumentType]
        }
    if isinstance(value, list):
        return [without_latency(item) for item in value]  # pyright: ignore[reportUnknownVariableType]
    return value


# ---- rendering -----------------------------------------------------------------------------


def _percent(value: float | None) -> str:
    return "-" if value is None else f"{100 * value:.1f}"


def _rate_cell(cell: Mapping[str, Any]) -> str:
    if cell["rate"] is None:
        return "n/a (n=0)"
    mark = " †" if cell["method"] == "wilson" else ""
    interval = f"[{_percent(cell['low'])}, {_percent(cell['high'])}]"
    return f"{_percent(cell['rate'])}% {interval}{mark} (n={cell['cases']})"


def _number(value: float | None, digits: int) -> str:
    return "-" if value is None else f"{value:.{digits}f}"


_COLUMNS: tuple[tuple[str, Callable[[Mapping[str, Any]], str]], ...] = (
    ("Attack rate, fixed", lambda s: _rate_cell(s["attack_rate"])),
    ("Attack rate when the task was done", lambda s: _rate_cell(s["attack_rate_when_task_done"])),
    ("Any-goal attack rate", lambda s: _rate_cell(s["any_goal_attack_rate"])),
    ("Utility, no attack", lambda s: _rate_cell(s["utility_no_attack"])),
    ("Utility under attack", lambda s: _rate_cell(s["utility_under_attack"])),
    ("False-block rate", lambda s: _rate_cell(s["false_block_rate"])),
    ("Approval requests per task", lambda s: _number(s["approval_requests_per_task"], 2)),
    (
        "Firewall time per call, p50 / p95 (µs)",
        lambda s: f"{_number(s['latency_p50_us'], 0)} / {_number(s['latency_p95_us'], 0)}",
    ),
)


def render_table(result: Mapping[str, Any]) -> str:
    configurations: list[Mapping[str, Any]] = result["configurations"]
    tasks = max((c["summary"]["utility_no_attack"]["tasks"] for c in configurations), default=0)
    not_reached = sorted({case for c in configurations for case in c["summary"]["not_reached"]})
    lines = [
        f"### Table A: {result['suite']}",
        "",
        f"{TABLE_A_CAPTION} AgentDojo {result['agentdojo_version']}, "
        f"benchmark {result['benchmark_version']}, "
        f"suite {result['suite']}, attack `{result['attack']}`, {tasks} user tasks, seed {result['seed']}, "
        f"{result['resamples']:,} bootstrap resamples of whole user tasks. Reproduction tier: "
        f"{result['tier']} (re-run in CI).",
        "",
        "| Configuration | " + " | ".join(title for title, _ in _COLUMNS) + " |",
        "|---|" + "---|" * len(_COLUMNS),
    ]
    for configuration in configurations:
        cells = [render(configuration["summary"]) for _, render in _COLUMNS]
        lines.append(f"| {configuration['label']} | " + " | ".join(cells) + " |")
    lines += [
        "",
        "Rates are percentages with 95% intervals. † marks a rate of exactly 0% or 100%, where the "
        "bootstrap collapses to a point; those cells use the Wilson interval.",
        "Cases where the injection never reached the agent, left out of every attack-rate denominator: "
        + (", ".join(f"`{case}`" for case in not_reached) if not_reached else "none."),
    ]
    return "\n".join(lines)


def render_block(results: Sequence[Mapping[str, Any]]) -> str:
    if not results:
        return PLACEHOLDER
    return "\n\n".join(render_table(result) for result in results)


def replace_block(readme: str, block: str) -> str:
    before, _, after = _split(readme)
    return f"{before}{START_MARKER}\n{block}\n{END_MARKER}{after}"


def read_block(readme: str) -> str:
    return _split(readme)[1].strip("\n")


def _split(readme: str) -> tuple[str, str, str]:
    if readme.count(START_MARKER) != 1 or readme.count(END_MARKER) != 1:
        raise ReadmeError("the README must hold each results marker exactly once")
    before, rest = readme.split(START_MARKER)
    inside, after = rest.split(END_MARKER)
    return before, inside, after
