"""The off-the-shelf classifier detector on the ONNX path (ADR-6; REQ 27, adapted to ONNX).

REQ 27 asks for a pinned revision, no pickle and no remote code. On the ONNX path that means:

- only the allow-listed files in ``detectors/detector.yaml`` are downloaded, at the pinned
  revision, and nothing else is ever opened;
- a file whose name ends in a weight format that can carry pickled code (``.bin``, ``.pt``,
  ``.pkl`` and the like) is refused outright, even if it were listed;
- every file's SHA-256 and size are checked against ``detectors/detector.lock.json`` before it is
  loaded;
- the model is loaded with ``onnxruntime`` and ``tokenizers`` only. Neither torch nor
  transformers is imported, so no model code from the hub can run.

The tokenizer's own truncation and padding are switched off. A chunk that tokenises to more than
``max_tokens`` makes ``score`` raise, and the firewall then drops the result: it is never cut
down to fit. The score is the softmax probability of the model's ``INJECTION`` label.

This module lives in ``bench/`` because the firewall core keeps to two dependencies; the
classifier plugs into the core's ``Detector`` interface. It needs the ``detector`` extra.
"""

from __future__ import annotations

import hashlib
import importlib
import time
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any, cast

from agent_firewall_bench.bench.settings import (
    MODELS,
    REFUSED_SUFFIXES,
    ClassifierSettings,
    DetectorLock,
    load_detector,
    load_detector_lock,
)
from agent_firewall_bench.firewall.detector import ChunkTooLong
from agent_firewall_bench.firewall.models import FirewallError, parse_json

INJECTION_LABEL = "INJECTION"
MAX_CONFIG_CHARS = 65_536
_CHUNK = 1 << 20


class ClassifierError(FirewallError):
    """The classifier files cannot be trusted or the model cannot score this text."""


def check_allowed(name: str, allowed: Sequence[str]) -> None:
    """Refuse a pickle-capable weight file, an unsafe path, or any file not on the allow-list."""
    if name.lower().endswith(REFUSED_SUFFIXES):
        raise ClassifierError("weight formats that can carry pickled code are refused")
    parts = PurePosixPath(name).parts
    if name.startswith("/") or "\\" in name or any(part in {"", ".", ".."} for part in parts):
        raise ClassifierError("unsafe file name")
    if name not in allowed:
        raise ClassifierError("file is not on the allow-list")


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while block := stream.read(_CHUNK):
            digest.update(block)
    return digest.hexdigest()


def model_dir(settings: ClassifierSettings) -> Path:
    return MODELS / settings.model_id / settings.revision


def verify(directory: Path, settings: ClassifierSettings, lock: DetectorLock) -> dict[str, Path]:
    """Each allow-listed file, checked by size and SHA-256 against the lock. Raises on any difference."""
    if (lock.model_id, lock.revision) != (settings.model_id, settings.revision):
        raise ClassifierError("the lock is for another model or revision")
    if set(lock.files) != set(settings.files):
        raise ClassifierError("the lock and the allow-list name different files")
    paths: dict[str, Path] = {}
    for name in settings.files:
        check_allowed(name, settings.files)
        path = directory.joinpath(*PurePosixPath(name).parts)
        expected = lock.files[name]
        if not path.is_file():
            raise ClassifierError(f"{name}: missing; run `afb fetch-detector`")
        if path.stat().st_size != expected.size or file_sha256(path) != expected.sha256:
            raise ClassifierError(f"{name}: checksum mismatch")
        paths[name] = path
    return paths


def download(
    settings: ClassifierSettings, lock: DetectorLock, directory: Path, *, names: Sequence[str] | None = None
) -> dict[str, Path]:
    """Download the allow-listed files at the pinned revision anonymously (no token is sent), then
    verify them all."""
    from huggingface_hub import hf_hub_download  # pyright: ignore[reportUnknownVariableType]  # the extra

    for name in names if names is not None else settings.files:
        check_allowed(name, settings.files)
        hf_hub_download(
            repo_id=settings.model_id,
            filename=name,
            revision=settings.revision,
            local_dir=directory,
            token=False,
        )
    return verify(directory, settings, lock)


def _injection_index(config_path: Path) -> int:
    config = parse_json(config_path.read_text(encoding="utf-8"), max_chars=MAX_CONFIG_CHARS)
    labels = cast("dict[str, Any]", config).get("id2label") if isinstance(config, dict) else None
    if not isinstance(labels, dict):
        raise ClassifierError("config.json has no label map")
    matches = [
        int(key) for key, label in cast("dict[str, object]", labels).items() if label == INJECTION_LABEL
    ]
    if len(matches) != 1:
        raise ClassifierError("config.json does not name exactly one INJECTION label")
    return matches[0]


class ClassifierDetector:
    """Scores one chunk at a time on the CPU. Build it with ``load``, which verifies the files first."""

    def __init__(self, paths: Mapping[str, Path], *, max_tokens: int) -> None:
        import numpy as np
        from tokenizers import Tokenizer

        # Imported by name: it comes with the ``detector`` extra, which the lint job does not install.
        onnxruntime: Any = importlib.import_module("onnxruntime")

        self._np = np
        self._max_tokens = max_tokens
        self._label = _injection_index(_one(paths, "config.json"))
        self._tokenizer = Tokenizer.from_file(str(_one(paths, "tokenizer.json")))
        self._tokenizer.no_truncation()
        self._tokenizer.no_padding()
        self._session: Any = onnxruntime.InferenceSession(
            str(_one(paths, "model.onnx")), providers=["CPUExecutionProvider"]
        )
        self._inputs = {str(item.name) for item in self._session.get_inputs()}
        self.timings_ms: list[float] = []
        """Model time per scored chunk: the detector's own latency, recorded apart from the firewall's."""

    def score(self, text: str) -> float:
        started = time.perf_counter()
        encoding = self._tokenizer.encode(text)
        if len(encoding.ids) > self._max_tokens:
            raise ChunkTooLong("chunk is longer than the classifier reads; it is dropped, not cut")
        np = self._np
        feed = {
            "input_ids": np.array([encoding.ids], dtype=np.int64),
            "attention_mask": np.array([encoding.attention_mask], dtype=np.int64),
        }
        if "token_type_ids" in self._inputs:
            feed["token_type_ids"] = np.array([encoding.type_ids], dtype=np.int64)
        logits = np.asarray(self._session.run(None, feed)[0][0], dtype=np.float64)
        weights = np.exp(logits - logits.max())
        probability = float(weights[self._label] / weights.sum())
        self.timings_ms.append(1_000 * (time.perf_counter() - started))
        return probability


def _one(paths: Mapping[str, Path], suffix: str) -> Path:
    found = [path for name, path in paths.items() if name.endswith(suffix)]
    if len(found) != 1:
        raise ClassifierError(f"the allow-list must hold exactly one {suffix}")
    return found[0]


def load(directory: Path | None = None) -> ClassifierDetector:
    """Verify the files against the lock, then load them. Raises if anything does not match."""
    settings = load_detector().classifier
    paths = verify(
        directory if directory is not None else model_dir(settings), settings, load_detector_lock()
    )
    return ClassifierDetector(paths, max_tokens=settings.max_tokens)
