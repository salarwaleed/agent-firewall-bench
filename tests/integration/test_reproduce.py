"""``reproduce`` writes results and the README block; ``check`` re-runs the core tier and catches drift.

Runs one user task of one suite only, with the no-defence configuration (the allow-all control).
"""

from __future__ import annotations

import json
from pathlib import Path

from agent_firewall_bench.bench import report
from agent_firewall_bench.bench.reproduce import check, reproduce

ONE_TASK = ["user_task_0"]


def test_reproduce_then_check_holds_and_catches_drift(tmp_path: Path) -> None:
    readme = tmp_path / "README.md"
    readme.write_text(f"# x\n\n{report.START_MARKER}\nold\n{report.END_MARKER}\n", encoding="utf-8")
    results = tmp_path / "results" / "sim"

    written = reproduce(results, readme, ["banking"], user_tasks=ONE_TASK)

    assert [path.name for path in written] == ["banking.json"]
    block = report.read_block(readme.read_text(encoding="utf-8"))
    assert "Table A: banking" in block and "No defence" in block
    assert check(results, readme, rerun=True, user_tasks=ONE_TASK) == []

    document = json.loads(written[0].read_text(encoding="utf-8"))
    document["configurations"][0]["summary"]["latency_p50_us"] = 12345.0  # latency only: the rerun ignores it
    written[0].write_text(json.dumps(document), encoding="utf-8")
    problems = check(results, readme, rerun=True, user_tasks=ONE_TASK)
    assert problems == ["README.md: the results block differs from what the results files render to"]

    document["configurations"][0]["cases"][0]["utility"] = False
    written[0].write_text(json.dumps(document), encoding="utf-8")
    assert "banking.json: a fresh run differs outside the latency fields" in check(
        results, readme, rerun=True, user_tasks=ONE_TASK
    )
