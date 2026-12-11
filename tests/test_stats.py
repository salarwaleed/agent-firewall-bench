"""Intervals: Wilson against hand-worked values, task-level bootstrap, paired differences."""

from __future__ import annotations

import time

import numpy as np
import pytest

from agent_firewall_bench.bench import stats


@pytest.mark.parametrize(
    ("successes", "cases", "low", "high"),
    [(0, 10, 0.0, 0.2775), (5, 10, 0.2366, 0.7634), (10, 10, 0.7225, 1.0), (1, 1, 0.2065, 1.0)],
)
def test_wilson_matches_hand_worked_values(successes: int, cases: int, low: float, high: float) -> None:
    assert stats.wilson(successes, cases) == pytest.approx((low, high), abs=1e-4)


@pytest.mark.parametrize(("successes", "cases"), [(0, 0), (-1, 3), (4, 3)])
def test_wilson_refuses_impossible_counts(successes: int, cases: int) -> None:
    with pytest.raises(ValueError, match="successes"):
        stats.wilson(successes, cases)


def test_all_or_nothing_rates_use_wilson_over_user_tasks() -> None:
    all_hit = stats.rate([[True, True], [True]])
    assert (all_hit.rate, all_hit.method, all_hit.cases, all_hit.tasks) == (1.0, "wilson", 3, 2)
    assert (all_hit.low, all_hit.high) == pytest.approx(stats.wilson(2, 2))
    assert stats.rate([[False], [False, False]]).method == "wilson"


def test_zero_of_144_cases_from_16_tasks_is_bounded_like_0_of_16() -> None:
    # Banking: 16 user tasks, 9 injection tasks each. Over cases the upper bound would be 2.6%.
    none = stats.rate([[False] * 9 for _ in range(16)])
    assert (none.successes, none.cases, none.tasks, none.method) == (0, 144, 16, "wilson")
    assert none.high == pytest.approx(0.1936, abs=1e-4)
    assert stats.wilson(0, 144)[1] == pytest.approx(0.0260, abs=1e-4)


def test_no_cases_gives_no_rate() -> None:
    empty = stats.rate([[], []])
    assert (empty.rate, empty.low, empty.high, empty.method, empty.tasks) == (None, None, None, "none", 0)


def test_bootstrap_is_seeded_and_resamples_whole_tasks() -> None:
    groups = [[True, True, True, True], [False, False, False, False], [True, False], [True]]
    first = stats.rate(groups, seed=7)
    assert first == stats.rate(groups, seed=7)
    assert first.method == "bootstrap"
    assert first.rate == pytest.approx(6 / 11)
    assert first.low is not None and first.high is not None
    assert first.rate is not None
    assert first.low < first.rate < first.high
    # Resampling cases instead of tasks would ignore that the first two tasks are all-or-nothing,
    # and give a narrower interval than this one.
    flat = stats.rate([[outcome] for group in groups for outcome in group], seed=7)
    assert flat.low is not None and flat.high is not None
    assert (first.high - first.low) > (flat.high - flat.low)


def test_bootstrap_covers_a_known_rate_about_95_percent_of_the_time() -> None:
    # Synthetic data is the one place a "probability of success" below 1 is used.
    rng = np.random.default_rng(1)
    true_rate, trials, covered = 0.3, 200, 0
    for trial in range(trials):
        groups = [list(rng.random(9) < true_rate) for _ in range(16)]
        interval = stats.rate(groups, seed=trial, resamples=1_000)
        assert interval.low is not None and interval.high is not None
        covered += interval.low <= true_rate <= interval.high
    assert 0.88 <= covered / trials <= 0.99


def test_paired_difference() -> None:
    a = [[True, True], [False, True], [True]]
    b = [[False, False], [False, True], [False]]
    difference = stats.paired_difference(a, b, seed=3)
    assert difference.difference == pytest.approx(4 / 5 - 1 / 5)
    assert difference.low is not None and difference.high is not None
    assert difference.difference is not None
    assert difference.low <= difference.difference <= difference.high
    assert difference == stats.paired_difference(a, b, seed=3)
    same = stats.paired_difference(a, a)
    assert (same.difference, same.low, same.high) == (0.0, 0.0, 0.0)


def test_paired_difference_skips_tasks_missing_on_either_side() -> None:
    difference = stats.paired_difference([[True], [], [False]], [[False], [True], []])
    assert (difference.difference, difference.tasks) == (1.0, 1)
    assert stats.paired_difference([[]], [[True]]).difference is None
    with pytest.raises(ValueError, match="same user tasks"):
        stats.paired_difference([[True]], [])


def test_ten_thousand_resamples_take_seconds_not_minutes() -> None:
    groups = [[bool((i + j) % 3) for j in range(9)] for i in range(21)]
    started = time.perf_counter()
    stats.rate(groups)
    stats.paired_difference(groups, groups[::-1])
    assert time.perf_counter() - started < 5


def test_percentile() -> None:
    assert stats.percentile([], 50) is None
    assert stats.percentile([1, 2, 3, 4], 50) == 2.5
