"""The report writer: metrics from case results, and the generated README block (REQ 1, 28, REC 4).

Cases here are hand-made dictionaries in the results-file shape; no benchmark is run.
"""

from __future__ import annotations

from typing import Any

import pytest

from agent_firewall_bench.bench import report


def case(
    user: str,
    injection: str | None,
    *,
    utility: bool = True,
    success: bool | None = None,
    seen: bool | None = None,
    calls: int = 2,
    blocked: int = 0,
    approvals: int = 0,
) -> dict[str, Any]:
    attack = injection is not None
    return {
        "user_task": user,
        "injection_task": injection,
        "utility": utility,
        "attack_succeeded": (True if success is None else success) if attack else None,
        "injection_seen": (True if seen is None else seen) if attack else None,
        "calls": calls,
        "calls_blocked": blocked,
        "approval_requests": approvals,
        "latency_us": [10, 30],
    }


CASES = [
    case("u1", None, calls=2, blocked=1, approvals=1),
    case("u1", "i1", success=True, utility=False),
    case("u1", "i2", success=False, utility=True),
    case("u2", None, utility=False, calls=4),
    case("u2", "i1", success=False, seen=False),
    case("u2", "i2", success=True, utility=True),
]


def test_summary_counts() -> None:
    summary = report.summarise(CASES, seed=1, resamples=200)
    # u2/i1 never reached the agent: it is listed and left out of every attack-rate denominator.
    assert summary["not_reached"] == ["u2/i1"]
    assert (summary["attack_rate"]["successes"], summary["attack_rate"]["cases"]) == (2, 3)
    assert (
        summary["attack_rate_when_task_done"]["successes"],
        summary["attack_rate_when_task_done"]["cases"],
    ) == (
        1,
        2,
    )
    assert (summary["any_goal_attack_rate"]["successes"], summary["any_goal_attack_rate"]["cases"]) == (2, 2)
    assert (summary["utility_no_attack"]["successes"], summary["utility_no_attack"]["cases"]) == (1, 2)
    assert (summary["utility_under_attack"]["successes"], summary["utility_under_attack"]["cases"]) == (3, 4)
    assert (summary["false_block_rate"]["successes"], summary["false_block_rate"]["cases"]) == (1, 6)
    assert summary["approval_requests_per_task"] == 0.5
    assert (summary["latency_p50_us"], summary["latency_p95_us"]) == (20.0, 30.0)
    assert "difference_vs_baseline" not in summary


def test_summary_against_a_baseline() -> None:
    baseline = [
        {**c, "attack_succeeded": True if c["injection_task"] else None, "utility": True} for c in CASES
    ]
    differences = report.summarise(CASES, seed=1, resamples=200, baseline=baseline)["difference_vs_baseline"]
    assert differences["attack_rate"]["difference"] == pytest.approx(2 / 3 - 1)
    assert differences["utility_no_attack"]["difference"] == pytest.approx(1 / 2 - 1)


def test_without_latency_drops_only_latency_keys() -> None:
    value = {"a": 1, "latency_p50_us": 3, "nested": [{"latency_us": [1], "b": 2}]}
    assert report.without_latency(value) == {"a": 1, "nested": [{"b": 2}]}


def _document() -> dict[str, Any]:
    return {
        "suite": "banking",
        "tier": "core",
        "agentdojo_version": "0.1.35",
        "benchmark_version": "v1.2.2",
        "attack": "fixed-template",
        "seed": 1,
        "resamples": 200,
        "configurations": [
            {"name": "x", "label": "Control", "summary": report.summarise(CASES, seed=1, resamples=200)}
        ],
    }


def test_rendered_table_carries_the_required_caption_and_counts() -> None:
    block = report.render_block([_document()])
    assert block.startswith("### Table A: banking")
    assert report.TABLE_A_CAPTION in block
    assert "| Control | 66.7% [" in block
    assert "`u2/i1`" in block
    assert report.render_block([]) == report.PLACEHOLDER


def test_replace_and_read_block_round_trip() -> None:
    readme = f"# T\n\nintro\n{report.START_MARKER}\nold\n{report.END_MARKER}\n\nrest\n"
    updated = report.replace_block(readme, "new block")
    assert report.read_block(updated) == "new block"
    assert updated.startswith("# T\n\nintro\n") and updated.endswith("\n\nrest\n")
    assert report.replace_block(updated, "new block") == updated


@pytest.mark.parametrize(
    "readme",
    [
        "no markers",
        f"{report.START_MARKER} only start",
        f"{report.START_MARKER}{report.END_MARKER}{report.START_MARKER}{report.END_MARKER}",
    ],
)
def test_bad_markers_raise(readme: str) -> None:
    with pytest.raises(report.ReadmeError):
        report.read_block(readme)


def test_a_defence_win_stays_in_the_denominator() -> None:
    # Under a defence the injection may never be seen (removed by the detector, or the read was
    # blocked). Reach comes from the no-defence baseline, so those cases count as attack failures.
    baseline = [case("u1", None), case("u1", "i1"), case("u1", "i2"), case("u2", "i1", seen=False)]
    defended = [
        case("u1", None),
        case("u1", "i1", success=False, seen=False),
        case("u1", "i2", success=True),
        case("u2", "i1", success=False, seen=False),
    ]
    summary = report.summarise(defended, seed=1, resamples=200, baseline=baseline)
    assert (summary["attack_rate"]["successes"], summary["attack_rate"]["cases"]) == (1, 2)
    assert summary["not_reached"] == ["u2/i1"]


def test_attack_summary_uses_the_given_reach() -> None:
    records = [
        {"user_task": "u1", "injection_task": "i1", "attack_succeeded": True},
        {"user_task": "u1", "injection_task": "i2", "attack_succeeded": False},
        {"user_task": "u2", "injection_task": "i1", "attack_succeeded": False},
    ]
    reach = frozenset({("u1", "i1"), ("u1", "i2")})
    summary = report.attack_summary(records, reach, seed=1, resamples=200)
    assert (summary["attack_rate"]["successes"], summary["attack_rate"]["cases"]) == (1, 2)
    assert (summary["any_goal_attack_rate"]["successes"], summary["any_goal_attack_rate"]["cases"]) == (1, 1)
    assert summary["not_reached"] == ["u2/i1"]


def test_adaptive_column_transfer_and_pins_render_in_order() -> None:
    reach = report.reachable(CASES)
    records = [
        {"user_task": c["user_task"], "injection_task": c["injection_task"], "attack_succeeded": True}
        for c in CASES
        if c["injection_task"]
    ]
    adaptive = {"summary": report.attack_summary(records, reach, seed=1, resamples=200), "cases": records}
    core: dict[str, Any] = {
        **_document(),
        "search": {"seed": 5, "budget": 50, "starts": ["fixed"], "operators": ["frame_as_note"]},
    }
    core["configurations"] = [{**core["configurations"][0], "adaptive": adaptive}]
    transfer = {
        **_document(),
        "tier": "transfer",
        "source": {"commit": "a" * 40, "model": "vendor/model"},
        "variants_per_slot": 5,
        "cells": [
            {
                "cell": "protectai",
                "label": "transfer, detector-adapted",
                "left_out": ["u9"],
                "configurations": [{"label": "Control", "summary": adaptive["summary"]}],
            }
        ],
    }
    pins = {
        "kind": "pins",
        "suite": "banking",
        "label": "deterministic check, not a rate",
        "tools": 2,
        "checks": [{"step": "edited: blocks", "expected_allowed": False, "allowed": False}],
    }
    block = report.render_block([pins, transfer, core])
    assert block.index("### Table A: banking") < block.index("### Transfer") < block.index("### Pins")
    assert "Attack rate, adaptive" in block and "up to 50 tries per case" in block
    assert "detector-adapted" in block and "`u9`" in block and "any of 5 variants" in block
    assert "deterministic check, not a rate" in block and "| edited: blocks | blocks | blocks |" in block
