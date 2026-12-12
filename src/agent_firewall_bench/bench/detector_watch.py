"""A counter around the detector the firewall calls, so a slow machine cannot change the results.

The firewall makes one detector call at a time on a worker thread and gives up after its timeout
(``firewall.detector.score_within``). A call it gives up on ends in ``drop``, and its late score is
thrown away, so on a busy machine a timeout can turn a pass into a drop. That flatters the attack
rate, lowers utility, and changes which tries the adaptive search runs next. A results file with
any slow call is therefore void (``reproduce.detector_problems``), and so is one with any
detector error.

The wrapper sits outermost, outside any score cache, so the call count does not depend on what was
cached. Per configuration it counts, between two ``take`` calls:

- ``detector_calls``: every call;
- ``detector_refusals``: calls that refused, in time, a chunk too long to read whole
  (``ChunkTooLong``); the same on every machine, and reported, not void;
- ``detector_errors``: calls that raised anything else in time, or returned a score that is not a
  number in [0, 1]. The firewall drops or replaces the result either way, but a crash is not a
  measurement, so a results file with any error is void, like one with a slow call. The score is
  converted once, here: the firewall gets that plain ``float``, or NaN (which it flags) for an
  invalid score, so the count and the firewall's decision are about the same value;
- ``detector_slow_calls``: calls that took at least 90% of the timeout, or were still running when
  the next call started or the counts were taken. The firewall makes one call at a time, so an
  overlap can only mean it gave up on the earlier call. The 10% margin covers the small gap
  between the firewall's clock and this one;
- ``latency_detector_max_ms``: the slowest call. The ``latency`` prefix keeps it out of the
  reproduction check, since it depends on the machine.
"""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable
from functools import cache
from typing import Any

from agent_firewall_bench.firewall import Detector
from agent_firewall_bench.firewall.detector import ChunkTooLong, score_value

SLOW_FRACTION = 0.9


class WatchedDetector:
    def __init__(self, inner: Detector, *, timeout_seconds: float) -> None:
        self.inner = inner
        self._timeout_ms = round(timeout_seconds * 1000)
        self._slow_ns = int(SLOW_FRACTION * timeout_seconds * 1e9)
        self._lock = threading.Lock()
        self._running: dict[int, int] = {}  # call number -> start time, for calls not yet counted slow
        self._numbered = 0
        self._reset()

    def _reset(self) -> None:
        self._calls = self._refusals = self._errors = self._slow = 0
        self._max_ns = 0

    def _count_running_as_slow(self, now: int) -> None:
        for started in self._running.values():
            self._max_ns = max(self._max_ns, now - started)
        self._slow += len(self._running)
        self._running.clear()

    def score(self, text: str) -> float:
        with self._lock:
            started = time.perf_counter_ns()
            self._count_running_as_slow(started)
            self._calls += 1
            number = self._numbered
            self._numbered += 1
            self._running[number] = started
        outcome = "error"  # until the call returns a valid score
        try:
            value = score_value(self.inner.score(text))
            if value is None:
                return math.nan  # flagged by the firewall, and counted as an error below
            outcome = "valid"
            return value
        except ChunkTooLong:
            outcome = "refused"
            raise
        finally:
            with self._lock:
                elapsed = time.perf_counter_ns() - started
                self._max_ns = max(self._max_ns, elapsed)
                if self._running.pop(number, None) is not None:  # not already counted slow
                    if elapsed >= self._slow_ns:
                        self._slow += 1
                    elif outcome == "refused":
                        self._refusals += 1
                    elif outcome == "error":
                        self._errors += 1

    def take(self) -> dict[str, Any]:
        """The counts since the last ``take``, then start again from zero. A call still running is slow."""
        with self._lock:
            self._count_running_as_slow(time.perf_counter_ns())
            counts = {
                "detector_calls": self._calls,
                "detector_refusals": self._refusals,
                "detector_errors": self._errors,
                "detector_slow_calls": self._slow,
                "detector_timeout_ms": self._timeout_ms,
                "latency_detector_max_ms": round(self._max_ns / 1e6, 1),
            }
            self._reset()
        return counts


def watched(detector: Callable[[], Detector], timeout_seconds: float) -> Callable[[], WatchedDetector]:
    """One counter around ``detector()``, made on first use and shared by a configuration's firewalls."""
    return cache(lambda: WatchedDetector(detector(), timeout_seconds=timeout_seconds))
