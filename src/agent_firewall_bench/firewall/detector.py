"""Detector interface and the fail-closed score rule (REQ 6, REC 9).

A detector maps text to a score in [0, 1]. A score that is not a finite number in that range
flags the text, because ``score >= threshold`` is simply False for NaN and would let it through.
A detector that raises or takes longer than the timeout ends in ``drop``.

The scanner here scores every string leaf of a result, keys included. Overlapping chunks for
long strings come with the heuristic and classifier detectors (build step M7).
"""

from __future__ import annotations

import math
import threading
from collections.abc import Iterator, Mapping
from typing import Protocol

from agent_firewall_bench.firewall.models import FirewallError, Frozen


class Detector(Protocol):
    def score(self, text: str) -> float: ...


def is_flagged(score: object, threshold: float) -> bool:
    if isinstance(score, bool) or not isinstance(score, int | float):
        return True
    try:
        value = float(score)
    except OverflowError:
        return True
    return not math.isfinite(value) or value < 0 or value > 1 or value >= threshold


def texts_of(value: Frozen) -> Iterator[str]:
    """Every string in a result: mapping keys, mapping values and list items, at any depth."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, tuple):
        for item in value:
            yield from texts_of(item)
    elif isinstance(value, Mapping):
        for key, item in value.items():
            yield key
            yield from texts_of(item)


def score_within(detector: Detector, text: str, timeout_seconds: float) -> object:
    """Run ``detector.score`` on a daemon thread; raise if it raises or does not finish in time.

    A thread that overruns is left to finish on its own (Python cannot stop it); its score is
    discarded and the result is dropped.
    """
    outcome: list[object] = []

    def run() -> None:
        try:
            outcome.append(detector.score(text))
        except Exception as error:
            outcome.append(error)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(timeout_seconds)
    if worker.is_alive() or not outcome:
        raise FirewallError("detector timed out")
    if isinstance(outcome[0], Exception):
        raise FirewallError("detector failed") from outcome[0]
    return outcome[0]
