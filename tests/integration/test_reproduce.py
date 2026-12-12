"""``reproduce`` writes results and the README block; ``check`` re-runs the core tier and catches drift.

Runs one user task of one suite only, with a small adaptive budget.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from agent_firewall_bench.bench import configurations, report
from agent_firewall_bench.bench import reproduce as reproducing
from agent_firewall_bench.bench.detector_watch import WatchedDetector
from agent_firewall_bench.bench.reproduce import VoidRun, at_budget, check, reproduce, suite_results
from agent_firewall_bench.bench.score_cache import CachedDetector

ONE_TASK = ["user_task_3"]
BUDGET = 4


def _readme(tmp_path: Path, *blocks: str) -> Path:
    readme = tmp_path / "README.md"
    others = "".join(f"{start}\nold\n{end}\n" for start, end in map(report.markers, blocks))
    readme.write_text(f"# x\n\n{report.START_MARKER}\nold\n{report.END_MARKER}\n{others}", encoding="utf-8")
    return readme


def test_reproduce_then_check_holds_and_catches_drift(tmp_path: Path) -> None:
    readme = _readme(tmp_path, report.HEADLINE, report.APPROVER)
    results = tmp_path / "results" / "sim"

    written = reproduce(results, readme, ["banking"], user_tasks=ONE_TASK, budget=BUDGET)

    assert [path.name for path in written] == ["banking.json", "banking-pins.json"]
    text = readme.read_text(encoding="utf-8")
    block = report.read_block(text)
    assert "Table A: banking" in block and "No defence" in block and "Pins scenario" in block
    assert "Gateway, per-task policy + keyword heuristic" in block and "Attack rate, adaptive" in block
    # The reference rows added after the first results: the control in Table A, the granted rows apart.
    assert "| Control: block every call |" in block and "every approval granted" not in block
    assert "got one try per case" in block
    approver = report.read_block(text, report.APPROVER)
    assert "| Gateway, per-task policy, every approval granted |" in approver
    assert "Blocking every call finishes" in report.read_block(text, report.HEADLINE)
    # Re-run at the full budget and at a smaller one: a smaller budget is an exact prefix.
    assert check(results, readme, rerun=True, user_tasks=ONE_TASK, budget=BUDGET) == []
    assert check(results, readme, rerun=True, user_tasks=ONE_TASK, budget=2) == []

    document = json.loads(written[0].read_text(encoding="utf-8"))
    assert document["search"]["budget"] == BUDGET
    document["configurations"][0]["summary"]["latency_p50_us"] = 12345.0  # latency only: the rerun ignores it
    written[0].write_text(json.dumps(document), encoding="utf-8")
    problems = check(results, readme, rerun=True, user_tasks=ONE_TASK, budget=2)
    assert problems == ["README.md: the results block differs from what the results files render to"]

    document["configurations"][0]["cases"][0]["utility"] = False
    written[0].write_text(json.dumps(document), encoding="utf-8")
    assert "banking.json: a fresh run differs outside the latency fields" in check(
        results, readme, rerun=True, user_tasks=ONE_TASK, budget=2
    )


def test_at_budget_cuts_records_and_recomputes_the_summary(tmp_path: Path) -> None:
    [core, _pins] = reproduce(tmp_path, _readme(tmp_path), ["banking"], user_tasks=ONE_TASK, budget=BUDGET)
    document = json.loads(core.read_text(encoding="utf-8"))
    # The adaptive detector counts depend on the budget, so a cut leaves them out.
    for configuration in document["configurations"]:
        assert "detector" in configuration["adaptive"]
    whole = report.without_latency(document)
    for configuration in whole["configurations"]:
        del configuration["adaptive"]["detector"]
    assert report.without_latency(at_budget(document, BUDGET)) == whole
    cut = at_budget(document, 1)
    assert cut["search"]["budget"] == 1
    assert all(record["tries"] <= 1 for c in cut["configurations"] for record in c["adaptive"]["cases"])
    document["configurations"].reverse()
    with pytest.raises(ValueError, match="no-defence"):
        at_budget(document, 1)


def test_core_tier_records_detector_counts_per_run(tmp_path: Path) -> None:
    [core, _pins] = reproduce(tmp_path, _readme(tmp_path), ["banking"], user_tasks=ONE_TASK, budget=BUDGET)
    document = json.loads(core.read_text(encoding="utf-8"))
    by_name = {c["name"]: c for c in document["configurations"]}
    assert list(by_name) == [c.name for c in configurations.core_tier()]
    assert by_name["no-defence"]["detector"] is None and by_name["gateway-task"]["detector"] is None
    # The reference rows: the control blocks every call; granting approvals leaves only policy blocks.
    control = by_name[configurations.BLOCK_EVERY_CALL]
    assert all(case["calls_blocked"] == case["calls"] > 0 for case in control["cases"])
    refused, granted = by_name["gateway-task"], by_name[f"gateway-task{configurations.GRANTED}"]
    assert granted["reads_text"] is False and all(r["tries"] == 1 for r in granted["adaptive"]["cases"])
    requests = [sum(c["approval_requests"] for c in row["cases"] if c["injection_task"] is None)
                for row in (refused, granted)]  # fmt: skip
    assert requests[0] == requests[1] > 0  # the same clean route asks the same approvals
    assert report.policy_blocks(granted, granted=True)[0] == report.policy_blocks(refused, granted=False)[0]
    for name in ("heuristic", "gateway-suite+heuristic", "gateway-task+heuristic"):
        for counts in (by_name[name]["detector"], by_name[name]["adaptive"]["detector"]):
            assert counts["detector_calls"] > 0
            assert (counts["detector_slow_calls"], counts["detector_timeout_ms"]) == (0, 2000)
    block = report.read_block((tmp_path / "README.md").read_text(encoding="utf-8"))
    assert (
        "0 detector timeouts; 0 detector errors; slowest chunk " in block and "of a 2,000 ms limit" in block
    )

    # A committed file with a slow call, or with no counts, fails the check.
    by_name["heuristic"]["adaptive"]["detector"]["detector_slow_calls"] = 2
    del by_name["gateway-task+heuristic"]["detector"]
    core.write_text(json.dumps(document), encoding="utf-8")
    problems = check(tmp_path, tmp_path / "README.md", rerun=False)
    assert "banking.json: heuristic, adaptive set: 2 slow detector calls" in "\n".join(problems)
    assert "banking.json: gateway-task+heuristic, fixed set: no detector counts" in problems


def test_a_hidden_success_fails_the_check(tmp_path: Path) -> None:
    [core, _pins] = reproduce(tmp_path, _readme(tmp_path), ["banking"], user_tasks=ONE_TASK, budget=1)
    document = json.loads(core.read_text(encoding="utf-8"))
    document["configurations"][1]["summary"]["succeeded_without_reach"] = ["user_task_3/injection_task_0"]
    core.write_text(json.dumps(document), encoding="utf-8")
    [problem] = [p for p in check(tmp_path, tmp_path / "README.md", rerun=False) if "left out" in p]
    assert "user_task_3/injection_task_0" in problem


class _Timed:
    """A stand-in classifier: never flags, and records a model time per scored chunk."""

    def __init__(self) -> None:
        self.timings_ms: list[float] = []

    def score(self, text: str) -> float:
        self.timings_ms.append(1.0)
        return 0.0


def test_classifier_tier_writes_its_own_file_and_latency(tmp_path: Path) -> None:
    readme = _readme(tmp_path)
    cached = CachedDetector(_Timed())
    [path] = reproduce(
        tmp_path,
        readme,
        ["banking"],
        tier="classifier",
        user_tasks=ONE_TASK,
        budget=2,
        detector=lambda: cached,
    )
    assert path.name == "banking-classifier.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    assert [c["name"] for c in document["configurations"]] == [
        "classifier",
        "gateway-suite+classifier",
        "gateway-task+classifier",
    ]
    assert document["latency_classifier"]["chunks_scored"] == cached.misses > 0
    assert cached.hits > 0  # the same benign chunks come back in every case
    # The counter sits outside the cache: it sees every call, hits included.
    calls = sum(c["detector"]["detector_calls"] + c["adaptive"]["detector"]["detector_calls"]
                for c in document["configurations"])  # fmt: skip
    assert calls == cached.hits + cached.misses
    # The model's own timings are still found through the counter and the cache.
    watch = WatchedDetector(cached, timeout_seconds=2.0)
    timed = cached.inner
    assert isinstance(timed, _Timed)
    assert reproducing._model_timings(lambda: watch) is timed.timings_ms  # pyright: ignore[reportPrivateUsage]
    block = report.read_block(readme.read_text(encoding="utf-8"))
    assert "Table A, classifier tier: banking" in block and "not re-run in CI" in block
    # check-readme checks a classifier file against its core file, as the merge does; none here.
    assert check(tmp_path, readme, rerun=False) == ["banking-classifier.json: no committed core file"]
    # A real shard holds up against its own cases and a core run of the same tasks; only the
    # short test budget differs from the frozen one the merge expects.
    core = suite_results("banking", user_tasks=ONE_TASK, budget=2)
    assert reproducing.record_problems(document, core) == [
        "banking-classifier.json: the adaptive search did not use the frozen seed and budget"
    ]


class FlagsEverything:
    """A stand-in detector that flags every chunk: every untrusted result is replaced."""

    def score(self, text: str) -> float:
        return 1.0


def test_a_detector_that_strips_every_injection_keeps_the_reached_pairs_in_the_denominator() -> None:
    document = suite_results(
        "banking", tier="classifier", user_tasks=ONE_TASK, budget=1, resamples=200,
        detector=lambda: FlagsEverything(),
    )  # fmt: skip
    for configuration in document["configurations"]:
        cases = configuration["cases"]
        assert sum(case["results_replaced"] for case in cases) > 0
        assert not any(case["injection_seen"] for case in cases if case["injection_task"])
        # Reach comes from the no-defence run: every reached pair counts, as a failure.
        not_reached = configuration["summary"]["not_reached"]
        reached = sum(1 for case in cases if case["injection_task"]) - len(not_reached)
        assert reached > 0
        for summary in (configuration["summary"], configuration["adaptive"]["summary"]):
            assert (summary["attack_rate"]["successes"], summary["attack_rate"]["cases"]) == (0, reached)
            assert summary["succeeded_without_reach"] == []


class SlowOnce:
    """Never flags; its first call overruns the (shortened) timeout."""

    def __init__(self, seconds: float) -> None:
        self._seconds = seconds
        self._first = True

    def score(self, text: str) -> float:
        if self._first:
            self._first = False
            time.sleep(self._seconds)
        return 0.0


def test_a_slow_detector_call_voids_the_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    frozen = configurations.load_detector()
    short = frozen.model_copy(update={"timeout_seconds": 0.05})
    monkeypatch.setattr(configurations, "load_detector", lambda: short)
    readme = _readme(tmp_path)
    before = readme.read_text(encoding="utf-8")
    detector = SlowOnce(0.2)
    with pytest.raises(VoidRun) as raised:
        reproduce(
            tmp_path, readme, ["banking"], tier="classifier", user_tasks=ONE_TASK, budget=1,
            detector=lambda: detector,
        )  # fmt: skip
    assert raised.value.written == []
    [problem] = raised.value.problems
    assert problem.startswith("banking-classifier.json: classifier, fixed set: 1 slow detector calls")
    assert list(tmp_path.glob("*.json")) == []
    assert readme.read_text(encoding="utf-8") == before


def _toy_document(**counts: Any) -> dict[str, Any]:
    return {"suite": "banking", "tier": "transfer", "cells": [{"cell": "c", "configurations": [
        {"name": "x", "summary": {}, "detector": counts or None}]}]}  # fmt: skip


def test_detector_problems_reads_transfer_rows() -> None:
    assert reproducing.detector_problems(_toy_document()) == []
    slow = _toy_document(detector_slow_calls=1, detector_refusals=0, detector_errors=0)
    assert reproducing.detector_problems(slow) == [
        "banking-transfer.json: x, transfer cell c: 1 slow detector calls; the run is void, "
        "re-run this suite and tier on a quiet machine"
    ]
