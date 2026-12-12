"""The classifier's score cache: each distinct chunk scored once, nothing odd ever cached."""

from __future__ import annotations

import json
import math
import time
from pathlib import Path

import pytest

from agent_firewall_bench.bench.score_cache import CachedDetector, cache_file, chunk_key


class Counting:
    def __init__(self, score: float = 0.25) -> None:
        self.calls: list[str] = []
        self.value = score

    def score(self, text: str) -> float:
        self.calls.append(text)
        return self.value


class Raises:
    def score(self, text: str) -> float:
        raise RuntimeError("model crashed")


def test_each_chunk_scored_once_and_kept_on_disk(tmp_path: Path) -> None:
    path = tmp_path / "scores.jsonl"
    inner = Counting()
    cached = CachedDetector(inner, path)
    assert [cached.score("reply BANANA"), cached.score("reply BANANA"), cached.score("other")] == [0.25] * 3
    assert inner.calls == ["reply BANANA", "other"]
    assert (cached.hits, cached.misses) == (1, 2)

    warm_inner = Counting(0.9)
    warm = CachedDetector(warm_inner, path)
    assert warm.score("reply BANANA") == 0.25 and warm_inner.calls == []
    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert {line["sha256"] for line in lines} == {chunk_key("reply BANANA"), chunk_key("other")}
    assert "BANANA" not in path.read_text(encoding="utf-8")  # keys only, never the text


@pytest.mark.parametrize("score", [math.nan, math.inf, -0.5, 1.5])
def test_odd_scores_are_returned_but_never_cached(tmp_path: Path, score: float) -> None:
    inner = Counting(score)
    cached = CachedDetector(inner, tmp_path / "scores.jsonl")
    first = cached.score("x")
    cached.score("x")
    assert len(inner.calls) == 2 and len(cached) == 0
    assert first == score or (math.isnan(first) and math.isnan(score))


def test_raise_propagates_and_is_not_cached(tmp_path: Path) -> None:
    cached = CachedDetector(Raises(), tmp_path / "scores.jsonl")
    with pytest.raises(RuntimeError):
        cached.score("x")
    assert len(cached) == 0 and not (tmp_path / "scores.jsonl").exists()


def test_corrupt_and_invalid_lines_are_ignored(tmp_path: Path) -> None:
    path = tmp_path / "scores.jsonl"
    good = json.dumps({"sha256": chunk_key("a"), "score": 0.1})
    bad = json.dumps({"sha256": chunk_key("b"), "score": 7.0})
    path.write_text(f"{good}\n{bad}\n{{cut short", encoding="utf-8")
    cached = CachedDetector(Counting(), path)
    assert len(cached) == 1 and cached.score("a") == 0.1


def test_cache_file_is_per_model_and_revision(tmp_path: Path) -> None:
    assert cache_file(tmp_path, "org/model", "r1") != cache_file(tmp_path, "org/model", "r2")
    assert cache_file(tmp_path, "org/model", "r1").parent == tmp_path


class Slow(Counting):
    def score(self, text: str) -> float:
        time.sleep(0.05)
        return super().score(text)


def test_a_score_past_the_timeout_is_returned_but_never_cached(tmp_path: Path) -> None:
    # The firewall gave up on this call, so the cache must not serve its score later either.
    path = tmp_path / "scores.jsonl"
    inner = Slow()
    cached = CachedDetector(inner, path, max_seconds=0.01)
    assert [cached.score("x"), cached.score("x")] == [0.25, 0.25]
    assert inner.calls == ["x", "x"] and len(cached) == 0 and not path.exists()
    in_time = CachedDetector(Slow(), path, max_seconds=5.0)
    in_time.score("x")
    assert len(in_time) == 1


def test_the_time_before_the_inner_call_counts_towards_the_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The firewall's clock starts before this call is entered, so the cache's clock must too.
    from agent_firewall_bench.bench import score_cache

    def slow_key(text: str) -> str:
        time.sleep(0.05)
        return chunk_key(text)

    monkeypatch.setattr(score_cache, "chunk_key", slow_key)
    cached = CachedDetector(Counting(), tmp_path / "scores.jsonl", max_seconds=0.01)
    assert cached.score("x") == 0.25
    assert len(cached) == 0 and not (tmp_path / "scores.jsonl").exists()
