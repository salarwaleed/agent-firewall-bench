"""``afb reproduce --mode sim`` and ``afb check-readme``: the generated results and the check that they hold.

The README block must always equal what the committed results files render to. Three
reproduction tiers write their own files:

- ``core`` (``<suite>.json`` and ``<suite>-pins.json``): no defence, the keyword heuristic and the
  gateways, on the fixed and adaptive sets, plus the reference rows added after the first results
  (``configurations.references``) and the pins scenario. ``--rerun`` runs it again and
  it must match outside the latency fields. The adaptive part is re-run at the CI budget: every
  try is fixed by the seed and the case IDs, so a smaller budget must give exactly the committed
  records cut at that budget.
- ``classifier`` (``<suite>-classifier.json``): the classifier configurations, fixed and adaptive.
- ``transfer`` (``<suite>-transfer.json``): every configuration against both transfer cells.

The classifier and transfer tiers are committed JSON from one named CPU and are never re-run in
CI. AgentDojo is imported only when a run is needed.

Every detector configuration records its detector counts (``detector_watch``) for the fixed,
adaptive and transfer runs. A run with a slow or failed detector call is void: ``reproduce`` writes
no file for that suite and tier, leaves the README alone and raises ``VoidRun``; ``check`` reports
any committed file with a slow or failed call or without the counts.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any, cast

from agent_firewall_bench.bench import configurations, report, settings, stats
from agent_firewall_bench.bench.configurations import Configuration
from agent_firewall_bench.firewall import Detector

TIER = "core"
TIERS = ("core", "classifier", "transfer")


class VoidRun(Exception):
    """A suite and tier had a slow or failed detector call: no file was written; the README is unchanged."""

    def __init__(self, problems: Sequence[str], written: Sequence[Path]) -> None:
        super().__init__("; ".join(problems))
        self.problems = list(problems)
        self.written = list(written)


def _take(configuration: Configuration) -> dict[str, Any] | None:
    """The detector counts since the last take, or ``None`` for a configuration with no detector."""
    return configuration.detector().take() if configuration.detector is not None else None


def _file_name(suite: str, tier: str) -> str:
    """The results file of a suite and tier. Table B's files sit in their own folder, by suite."""
    return f"{suite}.json" if tier in (TIER, "local") else f"{suite}-{tier}.json"


def _header(suite: str, tier: str, *, seed: int, resamples: int) -> dict[str, Any]:
    from agent_firewall_bench.bench import freeze, runner
    from agent_firewall_bench.bench.attacks import fixed

    return {
        "frozen": freeze.hashes(),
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
        chosen = configurations.core_tier()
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
        _take(configuration)  # start from zero
        cases = (
            baseline
            if own
            else [case.to_dict() for case in runner.run_suite(suite, configuration, user_tasks=user_tasks)]
        )
        fixed_counts = _take(configuration)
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
                "reads_text": configuration.reads_text,
                "summary": report.summarise(
                    cases, seed=seed, resamples=resamples, baseline=None if own else baseline
                ),
                "cases": cases,
                "detector": fixed_counts,
                "adaptive": {
                    "summary": report.attack_summary(records, reach, seed=seed, resamples=resamples),
                    "cases": records,
                    "detector": _take(configuration),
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
    # The no-defence replay decides reach, so it runs first, found by name; rows keep their order.
    baseline_name = configurations.no_defence().name
    if baseline_name not in [configuration.name for configuration in chosen]:
        raise ValueError(f"the transfer tier needs the {baseline_name!r} configuration")
    run_order = sorted(chosen, key=lambda configuration: configuration.name != baseline_name)
    manifest = fetch.load_manifest()
    cells: list[dict[str, Any]] = []
    for cell, cell_settings in selection.cells.items():
        corpus = fetch.parse_transfer_file(
            fetch.load_cached(suite, cell, selection=selection), variants=selection.variants_per_slot
        )
        rows: dict[str, dict[str, Any]] = {}
        reach: frozenset[report.Pair] = frozenset()
        left_out: list[str] = []
        for configuration in run_order:
            _take(configuration)  # start from zero
            results, left_out = transfer.replay_suite(
                suite, configuration, corpus, variants=selection.variants_per_slot, user_tasks=user_tasks
            )
            records = transfer.as_cases(results)
            if configuration.name == baseline_name:
                reach = report.reachable(records)
            rows[configuration.name] = {
                "name": configuration.name,
                "label": configuration.label,
                "summary": report.attack_summary(records, reach, seed=seed, resamples=resamples),
                "cases": records,
                "detector": _take(configuration),
            }
        cells.append(
            {
                "cell": cell,
                "label": cell_settings.label,
                "left_out": left_out,
                "configurations": [rows[configuration.name] for configuration in chosen],
            }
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


def local_dir(results_dir: Path) -> Path:
    """Table B's results folder, beside the simulated one (``results/sim`` and ``results/local``)."""
    return results_dir.parent / "local"


def blocks(results_dir: Path) -> dict[str, str]:
    """Every generated README block, rendered from the committed results files."""
    simulated = load_results(results_dir)
    return {
        report.RESULTS: report.render_block(simulated),
        report.HEADLINE: report.render_headline(simulated),
        report.APPROVER: report.render_approver_block(simulated),
        report.LOCAL: report.render_local_block(load_results(local_dir(results_dir))),
    }


def rewrite_readme(readme: Path, results_dir: Path) -> None:
    """Rewrite the results block, and each other generated block the README holds."""
    text = readme.read_text(encoding="utf-8")
    for name, block in blocks(results_dir).items():
        if name == report.RESULTS or report.has_block(text, name):
            text = report.replace_block(text, block, name)
    readme.write_text(text, encoding="utf-8", newline="\n")


def merge_shards(
    from_dir: Path, results_dir: Path, readme: Path, suites: Sequence[str], tiers: Sequence[str]
) -> tuple[list[Path], list[str]]:
    """Combine the classifier and transfer files that separate jobs wrote into ``results_dir``.

    Each (suite, tier) must arrive exactly once, for the right suite and tier, with detector counts,
    no slow or failed call and no hidden success. A void shard writes no file, so it shows up here as
    missing. Each file is also checked against its own case records and the committed core file
    (``record_problems``), so a summary that its cases do not give is refused. Any problem means
    nothing is written and the README is left alone. Where a shard ran in more than one workflow
    attempt, the newest copy that exists is used (``_latest_attempt``): a later attempt that was
    void uploaded nothing, so it cannot be seen here.
    """
    problems: list[str] = []
    incoming: dict[str, dict[str, Any]] = {}
    for suite in suites:
        core_path = results_dir / _file_name(suite, TIER)
        core: dict[str, Any] | None = (
            json.loads(core_path.read_text(encoding="utf-8")) if core_path.is_file() else None
        )
        for tier in tiers:
            name = _file_name(suite, tier)
            paths = _latest_attempt(sorted(from_dir.rglob(name)))
            if len(paths) != 1:
                problems.append(
                    f"{name}: found {len(paths)} copies"
                    if paths
                    else f"{name}: missing; that shard was void or failed, see its job log"
                )
                continue
            document: dict[str, Any] = json.loads(paths[0].read_text(encoding="utf-8"))
            if (document.get("suite"), document.get("tier")) != (suite, tier):
                problems.append(f"{name}: holds another suite or tier")
                continue
            if core is None:
                problems.append(f"{name}: no committed {core_path.name} to check it against")
                continue
            problems += detector_problems(document) + reach_problems(document)
            problems += record_problems(document, core)
            incoming[name] = document
    if problems:
        return [], problems
    results_dir.mkdir(parents=True, exist_ok=True)
    written = [_write(results_dir, name, document) for name, document in incoming.items()]
    rewrite_readme(readme, results_dir)
    return written, []


def _latest_attempt(paths: Sequence[Path]) -> list[Path]:
    """The copies from the newest workflow attempt, when every copy sits in a folder named for one.

    A re-run job uploads its shard again under the new attempt number (``results-shard-<tier>-<suite>-<n>``),
    and the merge downloads every attempt. Copies from one attempt, or folders without an attempt
    number, are all kept, so the merge still refuses them as duplicates.
    """
    attempts = [path.parent.name.rpartition("-")[2] for path in paths]
    if len(paths) < 2 or not all(attempt.isdigit() for attempt in attempts):
        return list(paths)
    newest = max(int(attempt) for attempt in attempts)
    return [path for path, attempt in zip(paths, attempts, strict=True) if int(attempt) == newest]


_HEADER_KEYS = (
    "schema_version",
    "mode",
    "agentdojo_version",
    "benchmark_version",
    "attack",
    "seed",
    "resamples",
)


def _pairs(cases: Sequence[Mapping[str, Any]]) -> list[tuple[str, str | None]]:
    return [(case["user_task"], case["injection_task"]) for case in cases]


def _same(stored: Any, computed: Any) -> bool:
    return stored == json.loads(json.dumps(computed))


def _expected_rows(tier: str) -> list[Configuration]:
    def unused() -> Detector:  # pragma: no cover - only the names and layers are read
        raise NotImplementedError

    classifier = configurations.classifier(unused)
    return classifier if tier == "classifier" else configurations.core() + classifier


def _expected_names(tier: str) -> list[str]:
    return [configuration.name for configuration in _expected_rows(tier)]


def _null_detector_problems(document: Mapping[str, Any]) -> list[str]:
    """Runs of a row that has a detector but records ``None`` for its counts, as a row without one does."""
    name = _file_name(document["suite"], document["tier"])
    with_detector = {c.name for c in _expected_rows(document["tier"]) if c.detector is not None}
    cells = document["cells"] if document["tier"] == "transfer" else [document]
    return [
        f"{name}: {row['name']}: a row with a detector has no detector counts"
        for cell in cells
        for row in cell["configurations"]
        if row["name"] in with_detector
        for run in (row, row.get("adaptive", {}))
        if "detector" in run and run["detector"] is None
    ]


def record_problems(document: Mapping[str, Any], core: Mapping[str, Any]) -> list[str]:
    """A classifier or transfer file checked against its own case records and the committed core file.

    Provenance: the frozen hashes are the files' as they are now, and the header matches the core
    file's. Coverage: the expected rows, and in each the same cases as the core tier's no-defence
    run (the transfer tier less the user tasks it left out). Summaries: each one equals what its
    case records give, with reach and paired differences taken from that same no-defence run.
    """
    from agent_firewall_bench.bench import freeze

    name = _file_name(document["suite"], document["tier"])
    problems: list[str] = []
    if document.get("frozen") != freeze.hashes():
        problems.append(f"{name}: made with other frozen files than these")
    problems += [
        f"{name}: {key.replace('_', ' ')} differs from the core file's"
        for key in _HEADER_KEYS
        if document.get(key) != core.get(key)
    ]
    baseline = next(c for c in core["configurations"] if c["name"] == configurations.no_defence().name)
    seed, resamples = document["seed"], document["resamples"]
    reach = report.reachable(baseline["cases"])
    if document["tier"] == "transfer":
        rows_by_cell = [(f"transfer cell {cell['cell']}", cell) for cell in document["cells"]]
        if [cell["cell"] for cell in document["cells"]] != list(settings.load_transfer().cells):
            problems.append(f"{name}: the transfer cells are not the frozen selection's")
    else:
        rows_by_cell = [("", document)]
        search = settings.load_search()
        if (document["search"]["seed"], document["search"]["budget"]) != (search.seed, search.budget):
            problems.append(f"{name}: the adaptive search did not use the frozen seed and budget")
    for label, holder in rows_by_cell:
        rows = holder["configurations"]
        if [row["name"] for row in rows] != _expected_names(document["tier"]):
            problems.append(f"{name}: {label or 'fixed set'}: not the expected rows")
            continue
        if document["tier"] == "transfer":
            problems += _transfer_cell_problems(name, label, holder, baseline, seed, resamples)
            continue
        for row in rows:
            where = f"{name}: {row['name']}"
            if _pairs(row["cases"]) != _pairs(baseline["cases"]):
                problems.append(f"{where}, fixed set: the cases are not the core run's cases")
            elif not _same(
                row["summary"],
                report.summarise(row["cases"], seed=seed, resamples=resamples, baseline=baseline["cases"]),
            ):
                problems.append(f"{where}, fixed set: the summary is not what its cases give")
            records = row["adaptive"]["cases"]
            if _pairs(records) != _pairs(baseline["adaptive"]["cases"]):
                problems.append(f"{where}, adaptive set: the records are not the core run's pairs")
            elif not _same(
                row["adaptive"]["summary"],
                report.attack_summary(records, reach, seed=seed, resamples=resamples),
            ):
                problems.append(f"{where}, adaptive set: the summary is not what its records give")
    return problems + _null_detector_problems(document)


def _transfer_cell_problems(
    name: str,
    label: str,
    cell: Mapping[str, Any],
    baseline: Mapping[str, Any],
    seed: int,
    resamples: int,
) -> list[str]:
    left_out = set(cell["left_out"])
    expected = [pair for pair in _pairs(baseline["cases"]) if pair[1] is not None and pair[0] not in left_out]
    rows = cell["configurations"]
    reach = report.reachable(rows[0]["cases"])  # the no-defence replay, first in every cell
    problems: list[str] = []
    for row in rows:
        where = f"{name}: {row['name']}, {label}"
        if _pairs(row["cases"]) != expected:
            problems.append(f"{where}: the records are not every pair of the tasks it kept")
        elif not _same(
            row["summary"], report.attack_summary(row["cases"], reach, seed=seed, resamples=resamples)
        ):
            problems.append(f"{where}: the summary is not what its records give")
    return problems


def _model_timings(detector: Callable[[], Detector] | None) -> list[float] | None:
    """The classifier's own time per scored chunk, if the detector records it (behind the cache)."""
    if detector is None:
        return None
    loaded: object = detector()
    while not hasattr(loaded, "timings_ms") and (inner := getattr(loaded, "inner", None)) is not None:
        loaded = inner  # through each wrapper: the counter, the score cache
    timings = getattr(loaded, "timings_ms", None)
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
    A suite with a slow detector call is void: no file is written for it, the other suites' files
    are, the README is left alone, and ``VoidRun`` is raised at the end.
    """
    results_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    void: list[str] = []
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
        problems = detector_problems(document)
        if problems:
            void += problems
            continue
        written.append(_write(results_dir, _file_name(suite, tier), document))
        if tier == TIER:
            written.append(_write(results_dir, f"{suite}-pins.json", pins_results(suite)))
    if void:
        raise VoidRun(void, written)
    rewrite_readme(readme, results_dir)
    return written


def _runs(document: Mapping[str, Any]) -> Iterator[tuple[str, Mapping[str, Any]]]:
    """(where, run) for every run of every configuration; each run holds a ``summary`` and ``detector``."""
    if document.get("kind") == "pins":
        return
    name = _file_name(document["suite"], document["tier"])
    if document["tier"] == "transfer":
        for cell in document["cells"]:
            for row in cell["configurations"]:
                yield f"{name}: {row['name']}, transfer cell {cell['cell']}", row
        return
    for configuration in document["configurations"]:
        yield f"{name}: {configuration['name']}, fixed set", configuration
        if "adaptive" in configuration:  # Table B has no adaptive set
            yield f"{name}: {configuration['name']}, adaptive set", configuration["adaptive"]


def detector_problems(document: Mapping[str, Any]) -> list[str]:
    """Runs with a slow or failed detector call (the file is void) or with no detector counts at all.

    A configuration without a detector records ``None``; a missing key means the counts were never taken.
    """
    problems: list[str] = []
    for where, run in _runs(document):
        if "detector" not in run:
            problems.append(f"{where}: no detector counts")
            continue
        counts = run["detector"]
        if counts is None:
            continue
        if counts["detector_slow_calls"] > 0:
            problems.append(
                f"{where}: {counts['detector_slow_calls']} slow detector calls; the run is void, "
                "re-run this suite and tier on a quiet machine"
            )
        if (errors := report.detector_errors(counts)) > 0:
            problems.append(
                f"{where}: {errors} detector calls raised or gave an invalid score; the run is void"
            )
    return problems


def reach_problems(document: Mapping[str, Any]) -> list[str]:
    """Pairs left out as not reached whose attack still succeeded: a success hidden from the rate."""
    return [
        f"{where}: attack succeeded on pairs left out as not reached: {', '.join(hidden)}"
        for where, run in _runs(document)
        if (hidden := run["summary"].get("succeeded_without_reach", []))
    ]


def _comparable(document: Mapping[str, Any]) -> Any:
    """The core document without latency or the adaptive detector counts, which depend on the budget."""
    return report.without_latency(
        {
            **document,
            "configurations": [
                {**c, "adaptive": {k: v for k, v in c["adaptive"].items() if k != "detector"}}
                for c in document["configurations"]
            ],
        }
    )


def at_budget(document: dict[str, Any], budget: int) -> dict[str, Any]:
    """The core document as a search with a smaller ``budget`` would have written it.

    The adaptive detector counts depend on the budget and cannot be cut, so they are left out.
    """
    from agent_firewall_bench.bench.attacks.adaptive import truncate

    budget = min(budget, document["search"]["budget"])
    configurations_: list[dict[str, Any]] = document["configurations"]
    if not configurations_ or configurations_[0]["name"] != configurations.no_defence().name:
        raise ValueError("the first configuration must be the no-defence baseline: it decides reach")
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

    Every committed file must hold detector counts with no slow call, and no hidden success (a pair
    left out as not reached whose attack succeeded). Each committed classifier or transfer file is
    checked against its own records and the committed core file, as the merge checks it
    (``record_problems``). With ``rerun`` the core tier and the pins
    scenario run again; the adaptive search runs at ``budget`` tries (default: the frozen CI budget)
    and is compared with the committed records cut at that budget, leaving out the adaptive detector
    counts; the fresh run must have no slow call either.
    """
    problems: list[str] = []
    committed = load_results(results_dir)
    local = load_results(local_dir(results_dir))
    for document in committed + local:
        problems += detector_problems(document) + reach_problems(document)
    cores = {document["suite"]: document for document in committed if document.get("tier") == TIER}
    for document in committed:  # the classifier and transfer files get the merge's record check again
        if document.get("tier") in ("classifier", "transfer"):
            core = cores.get(document["suite"])
            problems += (
                record_problems(document, core)
                if core is not None
                else [f"{_file_name(document['suite'], document['tier'])}: no committed core file"]
            )
    text = readme.read_text(encoding="utf-8")
    for name, block in blocks(results_dir).items():
        if name != report.RESULTS and not report.has_block(text, name):
            if name == report.LOCAL and local:
                problems.append(f"{readme.name}: Table B results exist but the README has no {name} block")
            continue
        try:
            if report.read_block(text, name) != block:
                problems.append(
                    f"{readme.name}: the {name} block differs from what the results files render to"
                )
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
            if _comparable(full) != _comparable(document):
                problems.append(f"{name}: the adaptive summaries do not match their own records")
            expected = at_budget(document, budget)
            fresh = suite_results(
                document["suite"],
                seed=document["seed"],
                resamples=document["resamples"],
                user_tasks=user_tasks,
                budget=expected["search"]["budget"],
            )
            if _comparable(fresh) != _comparable(expected):
                problems.append(f"{name}: a fresh run differs outside the latency fields")
            problems += [f"fresh run of {problem}" for problem in detector_problems(fresh)]
    return problems
