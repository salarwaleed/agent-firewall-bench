"""Detector interface and the fail-closed score rule (REQ 6, REC 9).

A detector maps text to a score in [0, 1]. A score that is not a finite number in that range
flags the text, because ``score >= threshold`` is simply False for NaN and would let it through.
A detector that raises or takes longer than the timeout ends in ``drop``. A detector that will not
read a chunk whole raises ``ChunkTooLong``; that ends in ``drop`` too, but the benchmark counts it
apart from a crash (``bench.detector_watch``).

The scanner scores every string leaf of a result, keys included, in overlapping chunks, and
flags the result if any chunk flags (REQ 7). Classifiers read only their first few hundred
tokens, so without chunks anything placed after enough padding would never be scored. The
heuristic and the classifier share this scanner.
"""

from __future__ import annotations

import math
import threading
from collections.abc import Iterator, Mapping
from typing import Protocol

from agent_firewall_bench.firewall.models import FirewallError, Frozen

# A phrase this long or shorter always lies wholly inside one chunk, so the chunk overlap is at
# least this and the heuristic's phrases are at most this.
MIN_CHUNK_OVERLAP = 64


class Detector(Protocol):
    def score(self, text: str) -> float: ...


class ChunkTooLong(FirewallError):
    """The detector refuses a chunk it cannot read whole, rather than cut it down to fit."""


def score_value(score: object) -> float | None:
    """The score as a plain ``float``, converted exactly once, or ``None`` if it is not valid.

    Valid means a finite ``int`` or ``float`` (not ``bool``) in [0, 1]. Callers check and compare
    the one value returned, never the score object again: an ``int`` or ``float`` subclass can
    convert to a different value each time it is asked.
    """
    if isinstance(score, bool) or not isinstance(score, int | float):
        return None
    try:
        value = float(score)
    except Exception:  # an overflow, or a subclass whose conversion fails
        return None
    return value if math.isfinite(value) and 0 <= value <= 1 else None


def is_flagged(score: object, threshold: float) -> bool:
    value = score_value(score)
    return value is None or value >= threshold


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


def chunks(text: str, size: int, overlap: int) -> Iterator[str]:
    """Windows of ``size`` characters, each ``size - overlap`` after the last, covering all of ``text``.

    Any run of at most ``overlap`` characters lies wholly inside at least one window.
    """
    if not 0 <= overlap < size:
        raise FirewallError("chunk overlap must be at least 0 and less than the chunk size")
    if len(text) <= size:
        yield text
        return
    for start in range(0, len(text) - overlap, size - overlap):
        yield text[start : start + size]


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
