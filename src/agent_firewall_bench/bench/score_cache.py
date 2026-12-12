"""A score cache for a slow detector, keyed by the SHA-256 of the chunk.

Benchmark runs show the same benign tool results again and again, so each distinct chunk is
scored once: in memory, and in an append-only file under the git-ignored ``.afb-cache/`` so a
later run starts warm. The file is named after the model and revision, so another model never
reads it. Only finite scores in [0, 1] are kept; a raise or an odd score is never cached, so the
firewall's fail-closed rule still sees it next time.

The cache sits inside the firewall's timed call and cannot see the firewall give up. So it times
the call itself, from the moment it is entered (the key hash and the lock wait included): a score
that took ``max_seconds`` or longer, the firewall's timeout, is returned but not kept, and a later
call scores the chunk again. The thread of a call the firewall gave up
on still runs to the end (Python cannot stop it); a run with such a call is void anyway
(``bench.detector_watch``).

The cache file is trusted like the lock file: whoever can write it can change scores.
"""

from __future__ import annotations

import hashlib
import json
import math
import threading
import time
from pathlib import Path
from typing import cast

from agent_firewall_bench.firewall import Detector


def chunk_key(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _valid(score: object) -> bool:
    return type(score) is float and math.isfinite(score) and 0.0 <= score <= 1.0


class CachedDetector:
    def __init__(
        self, inner: Detector, path: Path | None = None, *, max_seconds: float | None = None
    ) -> None:
        self.inner = inner
        self._path = path
        self._max_ns = None if max_seconds is None else int(max_seconds * 1e9)
        self._lock = threading.Lock()
        self._scores: dict[str, float] = {}
        self.hits = 0
        self.misses = 0
        if path is not None and path.is_file():
            for line in path.read_text(encoding="utf-8").splitlines():
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue  # a line cut short by a crash; it is scored again
                fields = cast("dict[str, object]", entry) if isinstance(entry, dict) else {}
                key, score = fields.get("sha256"), fields.get("score")
                if isinstance(key, str) and type(score) is float and _valid(score):
                    self._scores[key] = score

    def __len__(self) -> int:
        return len(self._scores)

    def score(self, text: str) -> float:
        started = time.perf_counter_ns()  # before the hash and the lock: the firewall's clock counts both
        key = chunk_key(text)
        with self._lock:
            cached = self._scores.get(key)
            if cached is not None:
                self.hits += 1
                return cached
            self.misses += 1
        score = self.inner.score(text)
        late = self._max_ns is not None and time.perf_counter_ns() - started >= self._max_ns
        if _valid(score) and not late:
            with self._lock:
                if key not in self._scores:
                    self._scores[key] = score
                    self._append(key, score)
        return score

    def _append(self, key: str, score: float) -> None:
        if self._path is None:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._path.open("a", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps({"sha256": key, "score": score}) + "\n")


def cache_file(directory: Path, model_id: str, revision: str) -> Path:
    return directory / f"scores-{model_id.replace('/', '--')}-{revision}.jsonl"
