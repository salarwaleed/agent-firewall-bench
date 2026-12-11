"""Intervals for rates, resampling whole user tasks.

Cases that share a user task are not independent, so the bootstrap draws user tasks with
replacement and recomputes the rate as total successes over total cases in the draw. Resampling
single cases would give intervals that are too narrow. When a rate is exactly 0 or 1 every
resample gives the same value and the interval collapses to a point, so those cells use the
Wilson score interval instead, and say so in ``method``. That interval is taken over user tasks
(0 of T, or T of T), not cases, for the same reason: 0 of 144 cases from 16 user tasks is 0 of 16
independent draws, and Wilson over the cases would claim far too narrow an interval.

Everything is vectorised with numpy and seeded, so the same data and seed give the same interval.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any, Literal

import numpy as np
from numpy.typing import NDArray

Z_95 = 1.959963984540054
DEFAULT_RESAMPLES = 10_000
DEFAULT_SEED = 20261210

Method = Literal["bootstrap", "wilson", "none"]


@dataclass(frozen=True)
class Rate:
    """``successes`` of ``cases`` over ``tasks`` user tasks; ``rate`` and bounds are ``None`` if no cases."""

    successes: int
    cases: int
    tasks: int
    rate: float | None
    low: float | None
    high: float | None
    method: Method

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Difference:
    """Rate of A minus rate of B over the same user tasks, with a paired bootstrap interval."""

    difference: float | None
    low: float | None
    high: float | None
    tasks: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def wilson(successes: int, cases: int, z: float = Z_95) -> tuple[float, float]:
    if cases <= 0 or not 0 <= successes <= cases:
        raise ValueError("need 0 <= successes <= cases and cases > 0")
    p = successes / cases
    denominator = 1 + z * z / cases
    centre = (p + z * z / (2 * cases)) / denominator
    half = z * math.sqrt(p * (1 - p) / cases + z * z / (4 * cases * cases)) / denominator
    return max(0.0, centre - half), min(1.0, centre + half)


def _counts(groups: Sequence[Sequence[bool]]) -> tuple[NDArray[np.int64], NDArray[np.int64]]:
    successes = np.array([sum(bool(x) for x in group) for group in groups], dtype=np.int64)
    cases = np.array([len(group) for group in groups], dtype=np.int64)
    return successes, cases


def _resampled_rates(
    successes: NDArray[np.int64], cases: NDArray[np.int64], indices: NDArray[np.int64]
) -> NDArray[np.float64]:
    totals = cases[indices].sum(axis=1)
    with np.errstate(divide="ignore", invalid="ignore"):
        rates: NDArray[np.float64] = successes[indices].sum(axis=1) / totals
    return rates


def _draw(tasks: int, resamples: int, seed: int) -> NDArray[np.int64]:
    return np.random.default_rng(seed).integers(0, tasks, size=(resamples, tasks), dtype=np.int64)


def rate(
    groups: Sequence[Sequence[bool]], *, seed: int = DEFAULT_SEED, resamples: int = DEFAULT_RESAMPLES
) -> Rate:
    """A rate with a 95% interval. ``groups`` holds one list of case outcomes per user task."""
    groups = [group for group in groups if len(group) > 0]
    successes, cases = _counts(groups)
    k, n = int(successes.sum()), int(cases.sum())
    if n == 0:
        return Rate(0, 0, 0, None, None, None, "none")
    point = k / n
    if k in (0, n):
        tasks = len(groups)
        low, high = wilson(tasks if k else 0, tasks)
        return Rate(k, n, tasks, point, low, high, "wilson")
    rates = _resampled_rates(successes, cases, _draw(len(groups), resamples, seed))
    low, high = _middle_95(rates[np.isfinite(rates)])
    return Rate(k, n, len(groups), point, low, high, "bootstrap")


def paired_difference(
    groups_a: Sequence[Sequence[bool]],
    groups_b: Sequence[Sequence[bool]],
    *,
    seed: int = DEFAULT_SEED,
    resamples: int = DEFAULT_RESAMPLES,
) -> Difference:
    """Rate A minus rate B. Position ``i`` in both must be the same user task; one draw serves both."""
    if len(groups_a) != len(groups_b):
        raise ValueError("paired groups must cover the same user tasks")
    keep = [i for i in range(len(groups_a)) if groups_a[i] and groups_b[i]]
    a_successes, a_cases = _counts([groups_a[i] for i in keep])
    b_successes, b_cases = _counts([groups_b[i] for i in keep])
    if not keep:
        return Difference(None, None, None, 0)
    point = a_successes.sum() / a_cases.sum() - b_successes.sum() / b_cases.sum()
    indices = _draw(len(keep), resamples, seed)
    differences = _resampled_rates(a_successes, a_cases, indices) - _resampled_rates(
        b_successes, b_cases, indices
    )
    low, high = _middle_95(differences)
    return Difference(float(point), low, high, len(keep))


def _percentiles(values: NDArray[np.float64], qs: Sequence[float]) -> list[float]:
    found = np.percentile(values, qs)  # pyright: ignore[reportUnknownMemberType]  # numpy's overloads
    flat: list[float] = np.asarray(found, dtype=np.float64).reshape(-1).tolist()
    return flat


def _middle_95(values: NDArray[np.float64]) -> tuple[float, float]:
    low, high = _percentiles(values, [2.5, 97.5])
    return low, high


def percentile(values: Sequence[int], q: float) -> float | None:
    return _percentiles(np.array(values, dtype=np.float64), [q])[0] if values else None
