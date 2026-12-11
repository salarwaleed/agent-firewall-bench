"""``afb merge --mode sim``: the shard files of the long tiers, combined, with the void rule kept.

A void shard writes no file, so the merge sees it as missing. Any problem means nothing is written
and the README is left alone; a void shard is never silently dropped from a merged result.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent_firewall_bench import cli
from agent_firewall_bench.bench import report
from tests.test_report import CASES

SUITES = ["banking", "slack"]


def _counts(slow: int = 0) -> dict[str, Any]:
    return {
        "detector_calls": 40,
        "detector_refusals": 0,
        "detector_slow_calls": slow,
        "detector_timeout_ms": 2000,
        "latency_detector_max_ms": 300.0,
    }


def _classifier_file(suite: str, slow: int = 0) -> dict[str, Any]:
    summary = report.summarise(CASES, seed=1, resamples=200)
    adaptive = report.attack_summary(CASES, report.reachable(CASES), seed=1, resamples=200)
    return {
        "suite": suite,
        "tier": "classifier",
        "agentdojo_version": "0.1.35",
        "benchmark_version": "v1.2.2",
        "attack": "fixed-template",
        "seed": 1,
        "resamples": 200,
        "search": {"seed": 7, "budget": 50, "starts": ["fixed"], "operators": ["reorder"]},
        "configurations": [
            {
                "name": "classifier",
                "label": "Detector: classifier",
                "summary": summary,
                "detector": _counts(slow),
                "adaptive": {"summary": adaptive, "detector": _counts()},
            }
        ],
    }


def _shard(root: Path, suite: str, document: dict[str, Any]) -> None:
    folder = root / f"results-sim-classifier-{suite}-1"
    folder.mkdir(parents=True)
    (folder / f"{suite}-classifier.json").write_text(json.dumps(document), encoding="utf-8")


def _readme(tmp_path: Path) -> Path:
    readme = tmp_path / "README.md"
    start, end = report.markers(report.RESULTS)
    readme.write_text(f"# x\n\n{start}\nold\n{end}\n", encoding="utf-8")
    return readme


def _merge(tmp_path: Path, readme: Path) -> int:
    return cli.main(
        ["merge", "--mode", "sim", "--from", str(tmp_path / "shards"), "--tier", "classifier",
         "--results-dir", str(tmp_path / "results" / "sim"), "--readme", str(readme)]
    )  # fmt: skip


def test_complete_shards_merge_and_render(tmp_path: Path) -> None:
    readme = _readme(tmp_path)
    for suite in SUITES:
        _shard(tmp_path / "shards", suite, _classifier_file(suite))
    assert _merge(tmp_path, readme) == 0
    assert sorted(path.name for path in (tmp_path / "results" / "sim").iterdir()) == [
        "banking-classifier.json",
        "slack-classifier.json",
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
    assert not (tmp_path / "results").exists() and readme.read_text(encoding="utf-8") == before


def test_a_slow_call_in_a_shard_file_voids_the_merge(tmp_path: Path, capsys: Any) -> None:
    readme = _readme(tmp_path)
    _shard(tmp_path / "shards", "banking", _classifier_file("banking", slow=1))
    _shard(tmp_path / "shards", "slack", _classifier_file("slack"))
    assert _merge(tmp_path, readme) == 1
    assert "1 slow detector calls; the run is void" in capsys.readouterr().out
    assert not (tmp_path / "results").exists()


def test_a_file_for_another_suite_is_refused(tmp_path: Path, capsys: Any) -> None:
    readme = _readme(tmp_path)
    _shard(tmp_path / "shards", "banking", _classifier_file("slack"))
    _shard(tmp_path / "shards", "slack", _classifier_file("slack"))
    assert _merge(tmp_path, readme) == 1
    assert "banking-classifier.json: holds another suite or tier" in capsys.readouterr().out


def test_pending_tiers_are_listed_with_their_workflow() -> None:
    core = {**_classifier_file("banking"), "tier": "core"}
    lines = report.pending([core, _classifier_file("banking")])
    assert lines == [
        "- Transfer tier, banking: pending: runs on GitHub Actions "
        f"(manual workflow `{report.SIM_WORKFLOW}`)."
    ]
    assert "### Not yet run" in report.render_block([core])
    assert report.render_local_block([]) == report.LOCAL_PLACEHOLDER
