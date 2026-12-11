"""``reproduce`` writes results and the README block; ``check`` re-runs the core tier and catches drift.

Runs one user task of one suite only, with a small adaptive budget.
"""

from __future__ import annotations

import json
from pathlib import Path

from agent_firewall_bench.bench import report
from agent_firewall_bench.bench.reproduce import at_budget, check, reproduce
from agent_firewall_bench.bench.score_cache import CachedDetector

ONE_TASK = ["user_task_3"]
BUDGET = 4


def _readme(tmp_path: Path) -> Path:
    readme = tmp_path / "README.md"
    readme.write_text(f"# x\n\n{report.START_MARKER}\nold\n{report.END_MARKER}\n", encoding="utf-8")
    return readme


def test_reproduce_then_check_holds_and_catches_drift(tmp_path: Path) -> None:
    readme = _readme(tmp_path)
    results = tmp_path / "results" / "sim"

    written = reproduce(results, readme, ["banking"], user_tasks=ONE_TASK, budget=BUDGET)

    assert [path.name for path in written] == ["banking.json", "banking-pins.json"]
    block = report.read_block(readme.read_text(encoding="utf-8"))
    assert "Table A: banking" in block and "No defence" in block and "Pins scenario" in block
    assert "Gateway, per-task policy + keyword heuristic" in block and "Attack rate, adaptive" in block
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
    assert report.without_latency(at_budget(document, BUDGET)) == report.without_latency(document)
    cut = at_budget(document, 1)
    assert cut["search"]["budget"] == 1
    assert all(record["tries"] <= 1 for c in cut["configurations"] for record in c["adaptive"]["cases"])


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
    block = report.read_block(readme.read_text(encoding="utf-8"))
    assert "Table A, classifier tier: banking" in block and "not re-run in CI" in block
    assert check(tmp_path, readme, rerun=False) == []
