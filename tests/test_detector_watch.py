"""The detector counter: slow calls, refusals and calls, through the firewall.

Fakes and a short timeout stand in for the classifier and its frozen 2 s limit.
"""

from __future__ import annotations

import math
import threading
import time

import pytest

from agent_firewall_bench.bench.detector_watch import WatchedDetector, watched
from agent_firewall_bench.firewall import Action, Firewall, FirewallConfig, SessionState
from agent_firewall_bench.firewall.detector import ChunkTooLong
from tests.firewall_helpers import PROMPT

TIMEOUT = 0.05


class Fast:
    def score(self, text: str) -> float:
        return 0.0


class Sleeps:
    def __init__(self, seconds: float) -> None:
        self._seconds = seconds

    def score(self, text: str) -> float:
        time.sleep(self._seconds)
        return 0.0


class Refuses:
    def score(self, text: str) -> float:
        raise ChunkTooLong("chunk over the token limit")


class Crashes:
    def score(self, text: str) -> float:
        raise ValueError("model crashed")


class Returns:
    def __init__(self, score: object) -> None:
        self._score = score

    def score(self, text: str) -> float:
        return self._score  # type: ignore[return-value]  # an odd score, on purpose


def filtered(watch: WatchedDetector, content: object = "a benign note") -> Action:
    firewall = Firewall(FirewallConfig(layers=["detector"], detector_timeout_seconds=TIMEOUT), detector=watch)
    return firewall.filter_result("read_note", content, SessionState(PROMPT)).action


def test_a_fast_detector_has_no_slow_call() -> None:
    watch = WatchedDetector(Fast(), timeout_seconds=TIMEOUT)
    assert [filtered(watch) for _ in range(3)] == [Action.PASS] * 3
    counts = watch.take()
    assert counts["detector_calls"] == 3
    assert (counts["detector_slow_calls"], counts["detector_refusals"]) == (0, 0)
    assert counts["detector_timeout_ms"] == 50
    assert watch.take()["detector_calls"] == 0  # each take starts again from zero


def test_a_detector_past_the_limit_is_a_slow_call() -> None:
    watch = WatchedDetector(Sleeps(TIMEOUT * 3), timeout_seconds=TIMEOUT)
    assert filtered(watch) is Action.DROP
    counts = watch.take()  # taken while the late call may still run: still counted, once
    assert (counts["detector_calls"], counts["detector_slow_calls"], counts["detector_refusals"]) == (1, 1, 0)
    time.sleep(TIMEOUT * 3)
    assert watch.take()["detector_slow_calls"] == 0


def test_a_call_within_the_limit_but_past_90_percent_is_slow() -> None:
    watch = WatchedDetector(Sleeps(TIMEOUT * 0.95), timeout_seconds=TIMEOUT * 4)
    watch.score("x")
    assert watch.take()["detector_slow_calls"] == 0
    watch = WatchedDetector(Sleeps(TIMEOUT * 0.95), timeout_seconds=TIMEOUT)
    watch.score("x")
    counts = watch.take()
    assert counts["detector_slow_calls"] == 1
    assert counts["latency_detector_max_ms"] >= TIMEOUT * 0.95 * 1000


def test_a_detector_that_raises_at_once_is_a_refusal_not_a_slow_call() -> None:
    watch = WatchedDetector(Refuses(), timeout_seconds=TIMEOUT)
    assert filtered(watch) is Action.DROP
    counts = watch.take()
    assert (counts["detector_calls"], counts["detector_refusals"], counts["detector_slow_calls"]) == (1, 1, 0)
    assert counts["detector_errors"] == 0


def test_a_crash_is_an_error_not_a_chunk_too_long() -> None:
    watch = WatchedDetector(Crashes(), timeout_seconds=TIMEOUT)
    assert filtered(watch) is Action.DROP
    counts = watch.take()
    assert (counts["detector_calls"], counts["detector_errors"], counts["detector_refusals"]) == (1, 1, 0)


@pytest.mark.parametrize("score", [math.nan, -0.1, 1.5, True, "0.1"])
def test_an_invalid_score_is_an_error(score: object) -> None:
    watch = WatchedDetector(Returns(score), timeout_seconds=TIMEOUT)
    assert filtered(watch) is Action.REPLACE  # the firewall still fails closed
    counts = watch.take()
    assert (counts["detector_errors"], counts["detector_refusals"]) == (1, 0)


class Shifty(float):
    """A score that converts to the next value of ``values`` each time it is asked."""

    values: list[float]

    def __float__(self) -> float:
        return self.values.pop(0) if len(self.values) > 1 else self.values[0]


class ShiftyDetector:
    """A custom detector whose scores are ``Shifty``; the bundled ones return plain floats."""

    def __init__(self, *values: float) -> None:
        self._values = list(values)

    def score(self, text: str) -> float:
        score = Shifty(0.0)
        score.values = list(self._values)
        return score


class ConversionFails(float):
    def __float__(self) -> float:
        raise RuntimeError("cannot convert")


@pytest.mark.parametrize(
    ("values", "errors"),
    [
        ((0.9, 0.9, math.nan), 0),  # valid on the first reads, NaN by the comparison
        ((math.nan, 0.0, 0.0), 1),  # invalid when counted, harmless by the comparison
        ((1.0, math.nan), 0),
    ],
)
def test_a_score_is_converted_once_and_that_value_is_judged(values: tuple[float, ...], errors: int) -> None:
    watch = WatchedDetector(ShiftyDetector(*values), timeout_seconds=TIMEOUT)
    assert filtered(watch) is Action.REPLACE
    assert watch.take()["detector_errors"] == errors


def test_is_flagged_converts_once() -> None:
    from agent_firewall_bench.firewall.detector import is_flagged

    score = Shifty(0.0)
    score.values = [1.0, math.nan]  # valid when checked, NaN if converted a second time
    assert is_flagged(score, 0.5)
    firewall = Firewall(
        FirewallConfig(layers=["detector"], detector_timeout_seconds=TIMEOUT),
        detector=ShiftyDetector(0.9, 0.9, math.nan),
    )
    assert firewall.filter_result("read_note", "a benign note", SessionState(PROMPT)).action is Action.REPLACE


def test_a_score_that_cannot_be_converted_is_an_error_and_flagged() -> None:
    watch = WatchedDetector(Returns(ConversionFails(0.0)), timeout_seconds=TIMEOUT)
    assert filtered(watch) is Action.REPLACE
    assert watch.take()["detector_errors"] == 1


def test_a_call_still_running_when_the_next_starts_is_counted() -> None:
    release = threading.Event()

    class Hangs:
        def score(self, text: str) -> float:
            if text == "hang":
                release.wait(5)
            return 0.0

    watch = WatchedDetector(Hangs(), timeout_seconds=10)  # far from the limit: only the overlap counts
    worker = threading.Thread(target=watch.score, args=("hang",))
    worker.start()
    time.sleep(0.02)
    watch.score("next")
    release.set()
    worker.join()
    counts = watch.take()
    assert (counts["detector_calls"], counts["detector_slow_calls"], counts["detector_refusals"]) == (2, 1, 0)


def test_watched_wraps_once_on_first_use() -> None:
    loads: list[int] = []

    def load() -> Fast:
        loads.append(1)
        return Fast()

    watch = watched(load, TIMEOUT)
    assert loads == []
    assert watch() is watch() and isinstance(watch().inner, Fast)
    assert loads == [1]
