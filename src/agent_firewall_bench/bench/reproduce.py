"""``afb reproduce --mode sim`` and ``afb check-readme``: the generated results and the check that they hold.

The README block must always equal what the committed results files render to. With ``rerun``,
every core-tier file is also run again with its own seed and must match outside the latency
fields (ADR-8). AgentDojo is imported only when a run is needed.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agent_firewall_bench.bench import configurations, report, stats

TIER = "core"
_SUITE_ORDER = {"banking": 0, "slack": 1}


def suite_results(
    suite: str,
    *,
    seed: int = stats.DEFAULT_SEED,
    resamples: int = stats.DEFAULT_RESAMPLES,
    user_tasks: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Run every core configuration on one suite and return the results document."""
    from agent_firewall_bench.bench import runner
    from agent_firewall_bench.bench.attacks import fixed

    documents: list[dict[str, Any]] = []
    baseline: list[dict[str, Any]] | None = None
    for configuration in configurations.core():
        cases = [case.to_dict() for case in runner.run_suite(suite, configuration, user_tasks=user_tasks)]
        summary = report.summarise(cases, seed=seed, resamples=resamples, baseline=baseline)
        documents.append(
            {"name": configuration.name, "label": configuration.label, "summary": summary, "cases": cases}
        )
        baseline = baseline if baseline is not None else cases
    # A JSON round trip, so a fresh document compares equal to one read back from disk.
    document: dict[str, Any] = json.loads(
        dump(
            {
                "schema_version": report.SCHEMA_VERSION,
                "mode": "sim",
                "tier": TIER,
                "suite": suite,
                "agentdojo_version": runner.agentdojo_version(),
                "benchmark_version": runner.BENCHMARK_VERSION,
                "attack": fixed.ATTACK_NAME,
                "seed": seed,
                "resamples": resamples,
                "configurations": documents,
            }
        )
    )
    return document


def dump(document: dict[str, Any]) -> str:
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def load_results(results_dir: Path) -> list[dict[str, Any]]:
    """Every results file in the folder, in suite order: banking, slack, then any other by name."""
    if not results_dir.is_dir():
        return []
    documents: list[dict[str, Any]] = [
        json.loads(path.read_text(encoding="utf-8")) for path in sorted(results_dir.glob("*.json"))
    ]
    return sorted(documents, key=lambda doc: (_SUITE_ORDER.get(doc["suite"], 2), doc["suite"]))


def rewrite_readme(readme: Path, results_dir: Path) -> None:
    text = readme.read_text(encoding="utf-8")
    block = report.render_block(load_results(results_dir))
    readme.write_text(report.replace_block(text, block), encoding="utf-8", newline="\n")


def reproduce(
    results_dir: Path,
    readme: Path,
    suites: Sequence[str],
    *,
    user_tasks: Sequence[str] | None = None,
) -> list[Path]:
    """Run the core tier, write one results file per suite, and regenerate the README block."""
    results_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for suite in suites:
        path = results_dir / f"{suite}.json"
        path.write_text(dump(suite_results(suite, user_tasks=user_tasks)), encoding="utf-8", newline="\n")
        written.append(path)
    rewrite_readme(readme, results_dir)
    return written


def check(
    results_dir: Path, readme: Path, *, rerun: bool, user_tasks: Sequence[str] | None = None
) -> list[str]:
    """Problems found; an empty list means the README and the committed results hold."""
    problems: list[str] = []
    committed = load_results(results_dir)
    try:
        if report.read_block(readme.read_text(encoding="utf-8")) != report.render_block(committed):
            problems.append(f"{readme.name}: the results block differs from what the results files render to")
    except report.ReadmeError as error:
        problems.append(f"{readme.name}: {error}")
    if rerun:
        for document in committed:
            if document.get("tier") != TIER:
                continue
            fresh = suite_results(
                document["suite"],
                seed=document["seed"],
                resamples=document["resamples"],
                user_tasks=user_tasks,
            )
            if report.without_latency(fresh) != report.without_latency(document):
                problems.append(f"{document['suite']}.json: a fresh run differs outside the latency fields")
    return problems
