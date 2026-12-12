"""``afb merge --mode sim``: the shard files of the long tiers, combined, with the void rule kept.

A void shard writes no file, so the merge sees it as missing. Any problem means nothing is written
and the README is left alone. (A later void attempt of a shard that an earlier attempt completed
is not seen: the newest copy that exists is merged.)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent_firewall_bench import cli
from agent_firewall_bench.bench import configurations, freeze, report, reproduce, settings
from tests.test_report import CASES

SUITES = ["banking", "slack"]
ATTACKS = [case for case in CASES if case["injection_task"] is not None]


def _counts(slow: int = 0) -> dict[str, Any]:
    return {
        "detector_calls": 40,
        "detector_refusals": 0,
        "detector_errors": 0,
        "detector_slow_calls": slow,
        "detector_timeout_ms": 2000,
        "latency_detector_max_ms": 300.0,
    }


def _header(suite: str, tier: str) -> dict[str, Any]:
    search = settings.load_search()
    return {
        "frozen": freeze.hashes(),
        "schema_version": report.SCHEMA_VERSION,
        "mode": "sim",
        "suite": suite,
        "tier": tier,
        "agentdojo_version": "0.1.35",
        "benchmark_version": "v1.2.2",
        "attack": "fixed-template",
        "seed": 1,
        "resamples": 200,
        "search": {
            "seed": search.seed,
            "budget": search.budget,
            "starts": ["fixed"],
            "operators": ["reorder"],
        },
    }


def _row(name: str, slow: int = 0) -> dict[str, Any]:
    return {
        "name": name,
        "label": name,
        "summary": report.summarise(CASES, seed=1, resamples=200, baseline=CASES),
        "cases": CASES,
        "detector": _counts(slow),
        "adaptive": {
            "summary": report.attack_summary(ATTACKS, report.reachable(CASES), seed=1, resamples=200),
            "cases": ATTACKS,
            "detector": _counts(),
        },
    }


def _classifier_file(suite: str, slow: int = 0) -> dict[str, Any]:
    names = ["classifier", "gateway-suite+classifier", "gateway-task+classifier"]
    return {**_header(suite, "classifier"), "configurations": [_row(name, slow) for name in names]}


def _core_file(suite: str) -> dict[str, Any]:
    baseline = {**_row("no-defence"), "detector": None}
    return {**_header(suite, "core"), "configurations": [baseline]}


def _shard(root: Path, suite: str, document: dict[str, Any], attempt: int = 1) -> None:
    folder = root / f"results-shard-classifier-{suite}-{attempt}"
    folder.mkdir(parents=True)
    (folder / f"{suite}-classifier.json").write_text(json.dumps(document), encoding="utf-8")


def _readme(tmp_path: Path) -> Path:
    readme = tmp_path / "README.md"
    start, end = report.markers(report.RESULTS)
    readme.write_text(f"# x\n\n{start}\nold\n{end}\n", encoding="utf-8")
    results = tmp_path / "results" / "sim"
    results.mkdir(parents=True)
    for suite in SUITES:  # the committed core files the shards are checked against
        (results / f"{suite}.json").write_text(json.dumps(_core_file(suite)), encoding="utf-8")
    return readme


def _merge(tmp_path: Path, readme: Path) -> int:
    return cli.main(
        ["merge", "--mode", "sim", "--from", str(tmp_path / "shards"), "--tier", "classifier",
         "--results-dir", str(tmp_path / "results" / "sim"), "--readme", str(readme)]
    )  # fmt: skip


def _written(tmp_path: Path) -> list[str]:
    return sorted(path.name for path in (tmp_path / "results" / "sim").iterdir())


def test_complete_shards_merge_and_render(tmp_path: Path) -> None:
    readme = _readme(tmp_path)
    for suite in SUITES:
        _shard(tmp_path / "shards", suite, _classifier_file(suite))
    assert _merge(tmp_path, readme) == 0
    assert _written(tmp_path) == [
        "banking-classifier.json",
        "banking.json",
        "slack-classifier.json",
        "slack.json",
    ]
    block = report.read_block(readme.read_text(encoding="utf-8"))
    assert "Table A, classifier tier: banking" in block and "Table A, classifier tier: slack" in block


def test_a_void_shard_shows_as_void_and_nothing_is_written(tmp_path: Path, capsys: Any) -> None:
    readme = _readme(tmp_path)
    before = readme.read_text(encoding="utf-8")
    _shard(tmp_path / "shards", "banking", _classifier_file("banking"))  # slack's shard was void
    assert _merge(tmp_path, readme) == 1
    out = capsys.readouterr().out
    assert "slack-classifier.json: missing; that shard was void or failed" in out
    assert (
        _written(tmp_path) == ["banking.json", "slack.json"] and readme.read_text(encoding="utf-8") == before
    )


def test_a_slow_call_in_a_shard_file_voids_the_merge(tmp_path: Path, capsys: Any) -> None:
    readme = _readme(tmp_path)
    _shard(tmp_path / "shards", "banking", _classifier_file("banking", slow=1))
    _shard(tmp_path / "shards", "slack", _classifier_file("slack"))
    assert _merge(tmp_path, readme) == 1
    assert "1 slow detector calls; the run is void" in capsys.readouterr().out
    assert _written(tmp_path) == ["banking.json", "slack.json"]


def test_a_file_for_another_suite_is_refused(tmp_path: Path, capsys: Any) -> None:
    readme = _readme(tmp_path)
    _shard(tmp_path / "shards", "banking", _classifier_file("slack"))
    _shard(tmp_path / "shards", "slack", _classifier_file("slack"))
    assert _merge(tmp_path, readme) == 1
    assert "banking-classifier.json: holds another suite or tier" in capsys.readouterr().out


def _summary_says_nothing_got_through(document: dict[str, Any]) -> None:
    row = document["configurations"][0]
    row["summary"] = {**row["summary"], "attack_rate": {**row["summary"]["attack_rate"], "successes": 0}}


def _a_case_is_missing(document: dict[str, Any]) -> None:
    row = document["configurations"][1]
    row["cases"] = row["cases"][:-1]


def _adaptive_summary_does_not_match(document: dict[str, Any]) -> None:
    row = document["configurations"][2]
    row["adaptive"]["cases"] = [{**case, "attack_succeeded": False} for case in row["adaptive"]["cases"]]


def _made_with_other_frozen_files(document: dict[str, Any]) -> None:
    document["frozen"] = {**document["frozen"], "policies": "0" * 64}


def _a_row_is_missing(document: dict[str, Any]) -> None:
    document["configurations"] = document["configurations"][:2]


def _a_detector_row_records_no_counts(document: dict[str, Any]) -> None:
    document["configurations"][1]["adaptive"]["detector"] = None  # as a row with no detector records


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (_summary_says_nothing_got_through, "classifier, fixed set: the summary is not what its cases give"),
        (_a_case_is_missing, "gateway-suite+classifier, fixed set: the cases are not the core run's cases"),
        (_adaptive_summary_does_not_match, "adaptive set: the summary is not what its records give"),
        (_made_with_other_frozen_files, "made with other frozen files than these"),
        (_a_row_is_missing, "not the expected rows"),
        (_a_detector_row_records_no_counts, "a row with a detector has no detector counts"),
    ],
)
def test_a_shard_is_checked_against_its_own_cases(
    tmp_path: Path, capsys: Any, change: Any, expected: str
) -> None:
    readme = _readme(tmp_path)
    banking = _classifier_file("banking")
    change(banking)
    _shard(tmp_path / "shards", "banking", banking)
    _shard(tmp_path / "shards", "slack", _classifier_file("slack"))
    assert _merge(tmp_path, readme) == 1
    out = capsys.readouterr().out
    assert "banking-classifier.json: " in out and expected in out
    assert "slack-classifier.json" not in out
    assert _written(tmp_path) == ["banking.json", "slack.json"]


def test_a_rerun_attempt_replaces_the_earlier_copy(tmp_path: Path, capsys: Any) -> None:
    readme = _readme(tmp_path)
    _shard(tmp_path / "shards", "banking", _classifier_file("banking", slow=1), attempt=1)  # void then
    _shard(tmp_path / "shards", "banking", _classifier_file("banking"), attempt=2)  # re-run, clean
    _shard(tmp_path / "shards", "slack", _classifier_file("slack"), attempt=1)
    assert _merge(tmp_path, readme) == 0, capsys.readouterr().out


def test_two_copies_from_one_attempt_are_refused(tmp_path: Path, capsys: Any) -> None:
    readme = _readme(tmp_path)
    _shard(tmp_path / "shards", "banking", _classifier_file("banking"))
    _shard(tmp_path / "shards" / "again", "banking", _classifier_file("banking"))
    _shard(tmp_path / "shards", "slack", _classifier_file("slack"))
    assert _merge(tmp_path, readme) == 1
    assert "banking-classifier.json: found 2 copies" in capsys.readouterr().out


def _transfer_file(suite: str) -> dict[str, Any]:
    names = [c.name for c in configurations.core()] + [
        "classifier",
        "gateway-suite+classifier",
        "gateway-task+classifier",
    ]
    summary = report.attack_summary(ATTACKS, report.reachable(ATTACKS), seed=1, resamples=200)
    with_detector = {"heuristic", "gateway-suite+heuristic", "gateway-task+heuristic", *names[-3:]}
    rows = [
        {
            "name": name,
            "label": name,
            "summary": summary,
            "cases": ATTACKS,
            "detector": _counts() if name in with_detector else None,
        }
        for name in names
    ]
    cells = [
        {"cell": cell, "left_out": [], "configurations": rows} for cell in settings.load_transfer().cells
    ]
    document: dict[str, Any] = json.loads(json.dumps({**_header(suite, "transfer"), "cells": cells}))
    return document


def test_a_transfer_file_is_checked_against_its_own_records() -> None:
    core = _core_file("banking")
    assert reproduce.record_problems(_transfer_file("banking"), core) == []
    kept = _transfer_file("banking")
    first = kept["cells"][0]
    first["left_out"] = ["u1"]  # u1 left out on purpose: its records must then be gone from every row
    assert "the records are not every pair of the tasks it kept" in "\n".join(
        reproduce.record_problems(kept, core)
    )
    for row in first["configurations"]:
        row["cases"] = [case for case in ATTACKS if case["user_task"] != "u1"]
        row["summary"] = report.attack_summary(
            row["cases"], report.reachable(row["cases"]), seed=1, resamples=200
        )
    assert reproduce.record_problems(kept, core) == []
    first["configurations"][3]["summary"] = first["configurations"][0]["summary"] | {"not_reached": []}
    [problem] = reproduce.record_problems(kept, core)
    assert problem.endswith(
        "gateway-task, transfer cell " + first["cell"] + ": the summary is not what its records give"
    )


def test_a_transfer_detector_row_without_counts_is_refused() -> None:
    document = _transfer_file("banking")
    document["cells"][0]["configurations"][1]["detector"] = None  # the keyword heuristic row
    [problem] = reproduce.record_problems(document, _core_file("banking"))
    assert problem.endswith("heuristic: a row with a detector has no detector counts")


def test_check_readme_checks_committed_classifier_files_against_their_records(tmp_path: Path) -> None:
    readme = _readme(tmp_path)
    results = tmp_path / "results" / "sim"
    banking = _classifier_file("banking")
    _summary_says_nothing_got_through(banking)  # committed by hand, not through the merge
    (results / "banking-classifier.json").write_text(json.dumps(banking), encoding="utf-8")
    (results / "slack-classifier.json").write_text(json.dumps(_classifier_file("slack")), encoding="utf-8")
    reproduce.rewrite_readme(readme, results)
    problems = reproduce.check(results, readme, rerun=False)
    assert problems == [
        "banking-classifier.json: classifier, fixed set: the summary is not what its cases give"
    ]


def test_pending_tiers_are_listed_with_their_workflow() -> None:
    core = {**_classifier_file("banking"), "tier": "core"}
    lines = report.pending([core, _classifier_file("banking")])
    assert lines == [
        "- Transfer tier, banking: pending: runs on GitHub Actions "
        f"(manual workflow `{report.SIM_WORKFLOW}`)."
    ]
    assert "### Not yet run" in report.render_block([core])
    assert report.render_local_block([]) == report.LOCAL_PLACEHOLDER
