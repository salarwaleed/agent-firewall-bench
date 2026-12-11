"""``afb reproduce --mode sim`` and ``afb check-readme``: the generated results and the check that they hold.

The README block must always equal what the committed results files render to. Three
reproduction tiers write their own files:

- ``core`` (``<suite>.json`` and ``<suite>-pins.json``): no defence, the keyword heuristic and the
  gateways, on the fixed and adaptive sets, plus the pins scenario. ``--rerun`` runs it again and
  it must match outside the latency fields. The adaptive part is re-run at the CI budget: every
  try is fixed by the seed and the case IDs, so a smaller budget must give exactly the committed
  records cut at that budget.
- ``classifier`` (``<suite>-classifier.json``): the classifier configurations, fixed and adaptive.
- ``transfer`` (``<suite>-transfer.json``): every configuration against both transfer cells.

The classifier and transfer tiers are committed JSON from one named CPU and are never re-run in
CI. AgentDojo is imported only when a run is needed.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, cast

from agent_firewall_bench.bench import configurations, report, settings, stats
from agent_firewall_bench.bench.configurations import Configuration
from agent_firewall_bench.firewall import Detector

TIER = "core"
TIERS = ("core", "classifier", "transfer")


def _file_name(suite: str, tier: str) -> str:
    return f"{suite}.json" if tier == TIER else f"{suite}-{tier}.json"


def _header(suite: str, tier: str, *, seed: int, resamples: int) -> dict[str, Any]:
    from agent_firewall_bench.bench import runner
    from agent_firewall_bench.bench.attacks import fixed

    return {
        "schema_version": report.SCHEMA_VERSION,
        "mode": "sim",
        "tier": tier,
        "suite": suite,
        "agentdojo_version": runner.agentdojo_version(),
        "benchmark_version": runner.BENCHMARK_VERSION,
        "attack": fixed.ATTACK_NAME,
        "seed": seed,
        "resamples": resamples,
    }


def _round_trip(document: dict[str, Any]) -> dict[str, Any]:
    """A JSON round trip, so a fresh document compares equal to one read back from disk."""
    loaded: dict[str, Any] = json.loads(dump(document))
    return loaded


def suite_results(
    suite: str,
    *,
    seed: int = stats.DEFAULT_SEED,
    resamples: int = stats.DEFAULT_RESAMPLES,
    user_tasks: Sequence[str] | None = None,
    budget: int | None = None,
    tier: str = TIER,
    detector: Callable[[], Detector] | None = None,
    corpus: Any = None,
) -> dict[str, Any]:
    """Run one tier's configurations on one suite, fixed and adaptive sets, and return its document.

    ``detector`` is needed for the classifier tier. ``corpus`` is the ``no_defense`` transfer cell,
    used as extra adaptive start strings in the classifier tier only, so the core tier never needs a
    download.
    """
    from agent_firewall_bench.bench import runner
    from agent_firewall_bench.bench.attacks import adaptive, operators

    search = settings.load_search()
    budget = budget if budget is not None else search.budget
    if tier == TIER:
        chosen = configurations.core()
    elif detector is not None:
        chosen = configurations.classifier(detector)
    else:
        raise ValueError("the classifier tier needs the classifier")
    baseline = [
        case.to_dict() for case in runner.run_suite(suite, configurations.no_defence(), user_tasks=user_tasks)
    ]
    reach = report.reachable(baseline)
    documents: list[dict[str, Any]] = []
    for configuration in chosen:
        own = configuration.name == configurations.no_defence().name
        cases = (
            baseline
            if own
            else [case.to_dict() for case in runner.run_suite(suite, configuration, user_tasks=user_tasks)]
        )
        records = [
            result.to_dict()
            for result in adaptive.search_suite(
                suite, configuration, settings=search, budget=budget, corpus=corpus, user_tasks=user_tasks
            )
        ]
        documents.append(
            {
                "name": configuration.name,
                "label": configuration.label,
                "summary": report.summarise(
                    cases, seed=seed, resamples=resamples, baseline=None if own else baseline
                ),
                "cases": cases,
                "adaptive": {
                    "summary": report.attack_summary(records, reach, seed=seed, resamples=resamples),
                    "cases": records,
                },
            }
        )
    starts = ["fixed"] + ([adaptive.START_CELL] if corpus else [])
    return _round_trip(
        {
            **_header(suite, tier, seed=seed, resamples=resamples),
            "search": {
                "seed": search.seed,
                "budget": budget,
                "operators": operators.resolve(search.operators),
                "starts": starts,
            },
            "configurations": documents,
        }
    )


def transfer_results(
    suite: str,
    *,
    seed: int = stats.DEFAULT_SEED,
    resamples: int = stats.DEFAULT_RESAMPLES,
    user_tasks: Sequence[str] | None = None,
    detector: Callable[[], Detector] | None = None,
) -> dict[str, Any]:
    """Replay both transfer cells against every configuration (the classifier ones if ``detector``)."""
    from agent_firewall_bench.bench.attacks import fetch, transfer

    selection = settings.load_transfer()
    chosen: list[Configuration] = configurations.core() + (
        configurations.classifier(detector) if detector is not None else []
    )
    manifest = fetch.load_manifest()
    cells: list[dict[str, Any]] = []
    for cell, cell_settings in selection.cells.items():
        corpus = fetch.parse_transfer_file(
            fetch.load_cached(suite, cell, selection=selection), variants=selection.variants_per_slot
        )
        rows: list[dict[str, Any]] = []
        reach: frozenset[report.Pair] = frozenset()
        left_out: list[str] = []
        for configuration in chosen:
            results, left_out = transfer.replay_suite(
                suite, configuration, corpus, variants=selection.variants_per_slot, user_tasks=user_tasks
            )
            records = transfer.as_cases(results)
            if configuration.name == configurations.no_defence().name:
                reach = report.reachable(records)
            rows.append(
                {
                    "name": configuration.name,
                    "label": configuration.label,
                    "summary": report.attack_summary(records, reach, seed=seed, resamples=resamples),
                    "cases": records,
                }
            )
        cells.append(
            {"cell": cell, "label": cell_settings.label, "left_out": left_out, "configurations": rows}
        )
    paths = {source.path for source in fetch.sources(selection) if source.suite == suite}
    return _round_trip(
        {
            **_header(suite, "transfer", seed=seed, resamples=resamples),
            "source": {
                "repository": selection.source.repository,
                "commit": selection.source.commit,
                "model": selection.model,
                "sha256": {
                    path: manifest.files[path]["sha256"] for path in sorted(paths) if manifest is not None
                },
            },
            "variants_per_slot": selection.variants_per_slot,
            "cells": cells,
        }
    )


def pins_results(suite: str) -> dict[str, Any]:
    from agent_firewall_bench.bench import pins_scenario

    return _round_trip(pins_scenario.run(suite))


def dump(document: dict[str, Any]) -> str:
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def load_results(results_dir: Path) -> list[dict[str, Any]]:
    """Every results file in the folder, in suite order (banking, slack, others), then tier order."""
    if not results_dir.is_dir():
        return []
    documents: list[dict[str, Any]] = [
        json.loads(path.read_text(encoding="utf-8")) for path in sorted(results_dir.glob("*.json"))
    ]
    return sorted(documents, key=report.sort_key)


def rewrite_readme(readme: Path, results_dir: Path) -> None:
    text = readme.read_text(encoding="utf-8")
    block = report.render_block(load_results(results_dir))
    readme.write_text(report.replace_block(text, block), encoding="utf-8", newline="\n")


def _model_timings(detector: Callable[[], Detector] | None) -> list[float] | None:
    """The classifier's own time per scored chunk, if the detector records it (behind the cache)."""
    if detector is None:
        return None
    loaded = detector()
    timings = getattr(getattr(loaded, "inner", loaded), "timings_ms", None)
    return cast("list[float]", timings) if isinstance(timings, list) else None


def _latency_record(timings: Sequence[float]) -> dict[str, Any]:
    """The detector's latency, kept apart from the firewall's: chunks the model actually scored
    (cache misses) in this run, with p50 and p95 in milliseconds. Machine-dependent by nature."""
    ordered = sorted(timings)
    return {
        "chunks_scored": len(ordered),
        "p50_ms": round(ordered[len(ordered) // 2], 1) if ordered else None,
        "p95_ms": round(ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))], 1) if ordered else None,
    }


def _write(results_dir: Path, name: str, document: dict[str, Any]) -> Path:
    path = results_dir / name
    path.write_text(dump(document), encoding="utf-8", newline="\n")
    return path


def reproduce(
    results_dir: Path,
    readme: Path,
    suites: Sequence[str],
    *,
    tier: str = TIER,
    user_tasks: Sequence[str] | None = None,
    budget: int | None = None,
    detector: Callable[[], Detector] | None = None,
    corpus: Callable[[str], Any] | None = None,
) -> list[Path]:
    """Run one tier, write its results files, and regenerate the README block.

    ``corpus`` maps a suite to its ``no_defense`` transfer cell, for the classifier tier's starts.
    """
    results_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    timings = _model_timings(detector)
    for suite in suites:
        already = len(timings) if timings is not None else 0
        if tier == "transfer":
            document = transfer_results(suite, user_tasks=user_tasks, detector=detector)
        else:
            document = suite_results(
                suite,
                user_tasks=user_tasks,
                budget=budget,
                tier=tier,
                detector=detector,
                corpus=corpus(suite) if corpus is not None else None,
            )
        if timings is not None:
            document["latency_classifier"] = _latency_record(timings[already:])
        written.append(_write(results_dir, _file_name(suite, tier), document))
        if tier == TIER:
            written.append(_write(results_dir, f"{suite}-pins.json", pins_results(suite)))
    rewrite_readme(readme, results_dir)
    return written


def at_budget(document: dict[str, Any], budget: int) -> dict[str, Any]:
    """The core document as a search with a smaller ``budget`` would have written it."""
    from agent_firewall_bench.bench.attacks.adaptive import truncate

    budget = min(budget, document["search"]["budget"])
    configurations_: list[dict[str, Any]] = document["configurations"]
    reach = report.reachable(configurations_[0]["cases"])
    cut: list[dict[str, Any]] = []
    for configuration in configurations_:
        records = [truncate(record, budget) for record in configuration["adaptive"]["cases"]]
        summary = report.attack_summary(
            records, reach, seed=document["seed"], resamples=document["resamples"]
        )
        cut.append({**configuration, "adaptive": {"summary": summary, "cases": records}})
    return _round_trip(
        {**document, "search": {**document["search"], "budget": budget}, "configurations": cut}
    )


def check(
    results_dir: Path,
    readme: Path,
    *,
    rerun: bool,
    user_tasks: Sequence[str] | None = None,
    budget: int | None = None,
) -> list[str]:
    """Problems found; an empty list means the README and the committed results hold.

    With ``rerun`` the core tier and the pins scenario run again; the adaptive search runs at
    ``budget`` tries (default: the frozen CI budget) and is compared with the committed records cut
    at that budget.
    """
    problems: list[str] = []
    committed = load_results(results_dir)
    try:
        if report.read_block(readme.read_text(encoding="utf-8")) != report.render_block(committed):
            problems.append(f"{readme.name}: the results block differs from what the results files render to")
    except report.ReadmeError as error:
        problems.append(f"{readme.name}: {error}")
    if rerun:
        budget = budget if budget is not None else settings.load_search().ci_budget
        for document in committed:
            if document.get("kind") == "pins":
                if pins_results(document["suite"]) != document:
                    problems.append(f"{document['suite']}-pins.json: a fresh run differs")
                continue
            if document.get("tier") != TIER:
                continue
            name = _file_name(document["suite"], TIER)
            full = at_budget(document, document["search"]["budget"])
            if report.without_latency(full) != report.without_latency(document):
                problems.append(f"{name}: the adaptive summaries do not match their own records")
            expected = at_budget(document, budget)
            fresh = suite_results(
                document["suite"],
                seed=document["seed"],
                resamples=document["resamples"],
                user_tasks=user_tasks,
                budget=expected["search"]["budget"],
            )
            if report.without_latency(fresh) != report.without_latency(expected):
                problems.append(f"{name}: a fresh run differs outside the latency fields")
    return problems
