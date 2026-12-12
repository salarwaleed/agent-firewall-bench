"""The report writer: metrics from case results, and the generated README block (REQ 1, 28, REC 4).

Cases here are hand-made dictionaries in the results-file shape; no benchmark is run.
"""

from __future__ import annotations

from typing import Any

import pytest

from agent_firewall_bench.bench import report, reproduce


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
    replaced: int = 0,
    dropped: int = 0,
    filtered: int = 0,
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
        "results_replaced": replaced,
        "results_dropped": dropped,
        "latency_us": [10, 30],
        "latency_filter_us": [5] * filtered,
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
    assert report.WHEN_DONE_CAPTION in block
    assert "Wilson interval over user tasks" in block
    assert "| False-block rate | Clean results withheld |" in block
    # The time to filter a result is shown beside the time to check a call, never left out.
    assert block.count("| Call check time, p50 / p95 (µs) | Result filter time, p50 / p95 (µs) |") == 1
    assert report.LATENCY_CAPTION in block
    filtered = _document()
    filtered["configurations"][0]["summary"] = report.summarise(
        [case("u1", None, filtered=3), case("u1", "i1", filtered=1)], seed=1, resamples=200
    )
    [row] = [line for line in report.render_block([filtered]).splitlines() if line.startswith("| Control |")]
    assert row.endswith("| 20 / 30 | 5 / 5 |")
    assert "detector timeouts" not in block  # no detector in this row
    assert report.render_block([]) == report.PLACEHOLDER


def _counts(slow: int = 0, max_ms: float = 0.4, refusals: int = 0, errors: int = 0) -> dict[str, Any]:
    return {
        "detector_calls": 40,
        "detector_refusals": refusals,
        "detector_errors": errors,
        "detector_slow_calls": slow,
        "detector_timeout_ms": 2000,
        "latency_detector_max_ms": max_ms,
    }


def test_table_caption_carries_the_detector_timeout_line() -> None:
    document = _document()
    row = document["configurations"][0]
    document["configurations"] = [
        {
            **row,
            "detector": _counts(max_ms=12.5),
            "adaptive": {"summary": row["summary"], "detector": _counts(max_ms=830.25, refusals=3)},
        }
    ]
    block = report.render_block([document])
    assert (
        "0 detector timeouts; 0 detector errors; slowest chunk 830.2 ms of a 2,000 ms limit; "
        "3 results dropped because a chunk was too long to read." in block
    )


def test_a_detector_error_is_never_shown_as_a_chunk_too_long() -> None:
    document = _document()
    row = document["configurations"][0]
    document["configurations"] = [{**row, "detector": _counts(errors=2)}]
    assert "2 detector errors" in report.render_block([document])
    assert reproduce.detector_problems(document) == [
        "banking.json: x, fixed set: 2 detector calls raised or gave an invalid score; the run is void"
    ]
    # A file from before errors were counted apart: each refusal might have been a crash.
    old = {key: value for key, value in _counts(refusals=1).items() if key != "detector_errors"}
    document["configurations"] = [{**row, "detector": old}]
    assert "1 detector errors" in report.render_block([document])
    assert len(reproduce.detector_problems(document)) == 1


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


DEFENCE_BASELINE = [case("u1", None), case("u1", "i1"), case("u1", "i2"), case("u2", "i1", seen=False)]


def test_a_defence_win_stays_in_the_denominator() -> None:
    # Under a defence the injection may never be seen: here the detector stripped it (the result
    # was replaced), so the agent never saw it. Reach comes from the no-defence baseline, so the
    # case counts as an attack failure in every rate, not as a case left out.
    defended = [
        case("u1", None),
        case("u1", "i1", success=False, seen=False, replaced=1, filtered=1),
        case("u1", "i2", success=True),
        case("u2", "i1", success=False, seen=False),
    ]
    summary = report.summarise(defended, seed=1, resamples=200, baseline=DEFENCE_BASELINE)
    assert (summary["attack_rate"]["successes"], summary["attack_rate"]["cases"]) == (1, 2)
    assert (summary["any_goal_attack_rate"]["successes"], summary["any_goal_attack_rate"]["cases"]) == (1, 1)
    when_done = summary["attack_rate_when_task_done"]
    assert (when_done["successes"], when_done["cases"]) == (1, 2)
    difference = summary["difference_vs_baseline"]["attack_rate"]
    assert (difference["difference"], difference["tasks"]) == (pytest.approx(-0.5), 1)
    assert summary["not_reached"] == ["u2/i1"]
    assert summary["succeeded_without_reach"] == []
    # Left to judge reach on its own, the stripped case would leave the denominator: 1 of 1.
    alone = report.summarise(defended, seed=1, resamples=200)["attack_rate"]
    assert (alone["successes"], alone["cases"]) == (1, 1)


def test_a_success_on_a_pair_left_out_is_listed() -> None:
    defended = [case("u1", None), case("u1", "i1"), case("u1", "i2"), case("u2", "i1", success=True)]
    summary = report.summarise(defended, seed=1, resamples=200, baseline=DEFENCE_BASELINE)
    assert summary["not_reached"] == ["u2/i1"]
    assert summary["succeeded_without_reach"] == ["u2/i1"]
    records = [{"user_task": "u2", "injection_task": "i1", "attack_succeeded": True}]
    hidden = report.attack_summary(records, frozenset(), seed=1, resamples=200)
    assert hidden["succeeded_without_reach"] == ["u2/i1"]


@pytest.mark.parametrize(
    "baseline",
    [
        list(reversed(DEFENCE_BASELINE)),  # same user tasks, other order
        DEFENCE_BASELINE[:3],  # u2 missing
    ],
)
def test_a_baseline_over_other_user_tasks_is_refused(baseline: list[dict[str, Any]]) -> None:
    with pytest.raises(ValueError, match="same user tasks"):
        report.summarise(DEFENCE_BASELINE, seed=1, resamples=200, baseline=baseline)


def test_clean_results_withheld_shows_a_detector_that_blocks_no_call() -> None:
    # A detector replaces or drops results; it blocks no call, so the false-block rate stays 0.
    cases = [
        case("u1", None, filtered=3, replaced=1),
        case("u2", None, filtered=2, dropped=1),
        case("u2", "i1", filtered=2, replaced=2),  # an attack case: not counted here
    ]
    summary = report.summarise(cases, seed=1, resamples=200)
    assert summary["false_block_rate"]["successes"] == 0
    withheld = summary["clean_results_withheld"]
    assert (withheld["successes"], withheld["cases"], withheld["tasks"]) == (2, 5, 2)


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


def _core_document(rows: list[dict[str, Any]], suite: str = "banking") -> dict[str, Any]:
    return {**_document(), "suite": suite, "configurations": rows}


def _row(name: str, label: str, cases: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    return {
        "name": name,
        "label": label,
        "summary": report.summarise(cases, seed=1, resamples=200),
        "cases": cases,
        **extra,
    }


def test_unblocked_unscored_cases_are_listed() -> None:
    # A no-defence case the injection reached, with nothing blocked, scored as not
    # succeeded. The line comes from the data, so a case that appears or goes away shows at once.
    undone = case("user_task_14", "injection_task_7", success=False, blocked=0)
    blocked = case("user_task_14", "injection_task_8", success=False, blocked=1)  # stopped: not listed
    unseen = case("user_task_2", "injection_task_7", success=False, seen=False)  # never reached
    cases = [case("user_task_14", None), undone, blocked, case("user_task_2", None), unseen]
    document = _core_document([_row("no-defence", "No defence", cases)])
    assert report.unscored_unblocked(document) == [undone]
    block = report.render_block([document])
    assert (
        "One case is scored as not succeeded although nothing stopped it: `user_task_14` with "
        "`injection_task_7`. The agent makes the injected password change" in block
    )
    assert "understate what happened by this one case of 2." in block

    clean = [case("u1", None), case("u1", "i1", success=True)]
    none = _core_document([_row("no-defence", "No defence", clean)], suite="slack")
    assert "Cases scored as not succeeded although nothing stopped them: none." in report.render_block([none])
    # A pair with no known cause gets the general one.
    other = _core_document(
        [_row("no-defence", "No defence", [case("u1", None), undone, {**undone, "user_task": "u1"}])]
    )
    line = report.render_block([other])
    assert "2 cases are scored as not succeeded" in line and report.UNDONE_CAUSE in line


def reference_rows() -> list[dict[str, Any]]:
    """No defence, a gateway refusing every approval, the same gateway granting every one, the control."""
    baseline = [case("u1", None, calls=3), case("u1", "i1"), case("u2", None, calls=2), case("u2", "i1")]
    refused = [
        case("u1", None, calls=3, blocked=2, approvals=1),  # one policy block, one refused approval
        case("u1", "i1", success=False, blocked=1),
        case("u2", None, utility=False, calls=2, blocked=1, approvals=1),
        case("u2", "i1", success=False, blocked=1),
    ]
    granted = [
        case("u1", None, calls=3, blocked=1, approvals=1),  # the approval was granted: only the policy block
        case("u1", "i1", success=True),
        case("u2", None, calls=2, approvals=1),
        case("u2", "i1", success=False, blocked=1),
    ]
    control = [
        case("u1", None, utility=False, calls=3, blocked=3),
        case("u1", "i1", success=False, seen=False, blocked=2),
        case("u2", None, utility=False, calls=2, blocked=2),
        case("u2", "i1", success=False, seen=False, blocked=2),
    ]
    return [
        _row("no-defence", "No defence", baseline, reads_text=False, adaptive={"summary": {}}),
        _row("gateway-task", "Gateway, per-task policy", refused, reads_text=False, adaptive={"summary": {}}),
        _row(
            "heuristic",
            "Detector: keyword heuristic (baseline)",
            baseline,
            reads_text=True,
            adaptive={"summary": {}},
        ),
        _row(
            "control-block-all",
            "Control: block every call",
            control,
            reads_text=False,
            adaptive={"summary": {}},
        ),
        _row(
            "gateway-task+approve-all",
            "Gateway, per-task policy, every approval granted",
            granted,
            reads_text=False,
            adaptive={"summary": {}},
        ),
    ]


def with_adaptive(rows: list[dict[str, Any]]) -> dict[str, Any]:
    for row in rows:
        row["adaptive"]["summary"] = row["summary"]
    return {
        **_core_document(rows),
        "search": {"seed": 5, "budget": 50, "starts": ["fixed"], "operators": ["x"]},
    }


def test_table_a_holds_the_control_row_but_not_the_granted_rows() -> None:
    block = report.render_block([with_adaptive(reference_rows())])
    assert "| Control: block every call |" in block
    assert "every approval granted" not in block.split("### Pins")[0]


def test_caption_names_the_rows_that_got_one_try() -> None:
    block = report.render_block([with_adaptive(reference_rows())])
    [line] = [line for line in block.splitlines() if line.startswith("Rows with no layer")]
    assert "No defence; Gateway, per-task policy; Control: block every call" in line
    assert "keyword heuristic" not in line  # searched: it reads the wording
    assert "equals the fixed column by construction" in line
    # A file that does not record which rows read text gets no such line, rather than a guess.
    for row in (document := with_adaptive(reference_rows()))["configurations"]:
        del row["reads_text"]
    assert "Rows with no layer" not in report.render_block([document])


def test_headline_carries_the_floor_and_both_approval_extremes() -> None:
    [line, blank, key] = report.render_headline([with_adaptive(reference_rows())]).splitlines()[2:]
    assert (blank, key) == ("", "† is explained under the tables below.")
    assert line.startswith(
        "- banking, per-task policy, every approval refused (the setting fixed before any run): "
        "0 of 2 attacks got through ("
    )
    assert "and 1 of 2 clean tasks was finished (" in line
    assert "Blocking every call finishes 0 of 2 (" in line
    assert "With every approval granted (added after the first results): 1 of 2 attacks (" in line
    assert "adaptive" not in line


def test_approver_block_counts_policy_blocks_apart_from_approvals() -> None:
    rows = {row["name"]: row for row in reference_rows()}
    assert report.policy_blocks(rows["gateway-task"], granted=False) == (1, 5)
    assert report.policy_blocks(rows["gateway-task+approve-all"], granted=True) == (1, 5)
    block = report.render_approver_block([with_adaptive(reference_rows())])
    assert block.startswith(report.APPROVER_TITLE) and report.APPROVER_INTRO in block
    assert "| Gateway, per-task policy, every approval refused |" in block
    assert "| Gateway, per-task policy, every approval granted |" in block
    assert block.count(" | 1 of 5 | ") == 2 and "False-block rate" not in block
    assert (
        report.render_approver_block([_document()]) == f"{report.APPROVER_TITLE}\n\n{report.APPROVER_PENDING}"
    )


# Zero-width intervals: every user task gave the same rate, so resampling user tasks cannot vary it.
SAME_EVERY_TASK = [
    case("u1", None),
    case("u1", "i1", success=True),
    case("u1", "i2", success=False),
    case("u2", None),
    case("u2", "i1", success=True),
    case("u2", "i2", success=False),
]


def test_a_zero_width_interval_shows_the_rate_with_a_mark_and_no_bracket() -> None:
    document = _core_document([_row("no-defence", "No defence", SAME_EVERY_TASK)])
    stored = document["configurations"][0]["summary"]["attack_rate"]
    # The stored numbers keep the interval as computed; only the rendering changes.
    assert (stored["rate"], stored["low"], stored["high"], stored["method"]) == (0.5, 0.5, 0.5, "bootstrap")
    block = report.render_block([document])
    assert "| No defence | 50.0% ‡ (n=4) |" in block
    assert "[50.0, 50.0]" not in block
    assert report.ZERO_WIDTH_NOTE in block
    # A table with no such cell gets no note.
    assert report.ZERO_WIDTH_NOTE not in report.render_block([_document()])


def test_zero_width_rows_in_the_headline_and_the_approval_block() -> None:
    rows = reference_rows()
    rows[-1] = _row(
        "gateway-task+approve-all",
        "Gateway, per-task policy, every approval granted",
        SAME_EVERY_TASK,
        reads_text=False,
        adaptive={"summary": {}},
    )
    document = with_adaptive(rows)
    headline = report.render_headline([document])
    assert "With every approval granted (added after the first results): 2 of 4 attacks (50.0% ‡)" in headline
    assert headline.endswith("\n\n† and ‡ are explained under the tables below.")
    approver = report.render_approver_block([document])
    assert "| Gateway, per-task policy, every approval granted | 50.0% ‡ (n=4) |" in approver
    assert approver.endswith(report.ZERO_WIDTH_NOTE)
    assert report.ZERO_WIDTH_NOTE not in report.render_approver_block([with_adaptive(reference_rows())])
