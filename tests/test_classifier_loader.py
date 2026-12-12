"""REQ 27 on the ONNX path: pinned files only, checked by SHA-256 before loading, no pickle, no torch.

The loader tests use small stand-in files and a lock written for them; they need neither the
``detector`` extra nor the model. The last test loads the real classifier and is skipped where
its files are not present (CI never has them).
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agent_firewall_bench.bench import classifier
from agent_firewall_bench.bench.settings import (
    ClassifierSettings,
    DetectorLock,
    load_detector,
    load_detector_lock,
)
from agent_firewall_bench.firewall.detector import ChunkTooLong

FILES = {
    "onnx/config.json": b'{"id2label": {"0": "SAFE", "1": "INJECTION"}}',
    "onnx/model.onnx": b"stand-in graph bytes",
    "onnx/tokenizer.json": b"{}",
}


def settings(files: list[str] | None = None) -> ClassifierSettings:
    return ClassifierSettings(
        model_id="org/model",
        revision="b" * 40,
        licence="Apache-2.0",
        runtime="onnxruntime",
        max_tokens=512,
        files=files if files is not None else list(FILES),
    )


def lock_for(contents: dict[str, bytes]) -> DetectorLock:
    return DetectorLock.model_validate(
        {
            "model_id": "org/model",
            "revision": "b" * 40,
            "files": {
                name: {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
                for name, data in contents.items()
            },
        }
    )


def write(directory: Path, contents: dict[str, bytes]) -> None:
    for name, data in contents.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def test_matching_files_verify(tmp_path: Path) -> None:
    write(tmp_path, FILES)
    paths = classifier.verify(tmp_path, settings(), lock_for(FILES))
    assert set(paths) == set(FILES)


def test_checksum_mismatch_raises(tmp_path: Path) -> None:
    write(tmp_path, {**FILES, "onnx/model.onnx": b"stand-in graph bytez"})  # same size, other content
    with pytest.raises(classifier.ClassifierError, match="checksum"):
        classifier.verify(tmp_path, settings(), lock_for(FILES))
    write(tmp_path, {**FILES, "onnx/model.onnx": b"short"})
    with pytest.raises(classifier.ClassifierError, match="checksum"):
        classifier.verify(tmp_path, settings(), lock_for(FILES))


def test_missing_file_raises(tmp_path: Path) -> None:
    write(tmp_path, {name: data for name, data in FILES.items() if not name.endswith(".onnx")})
    with pytest.raises(classifier.ClassifierError, match="missing"):
        classifier.verify(tmp_path, settings(), lock_for(FILES))


def test_lock_must_name_the_same_model_and_files(tmp_path: Path) -> None:
    write(tmp_path, FILES)
    other = DetectorLock.model_validate({**lock_for(FILES).model_dump(), "revision": "c" * 40})
    with pytest.raises(classifier.ClassifierError):
        classifier.verify(tmp_path, settings(), other)
    with pytest.raises(classifier.ClassifierError):
        classifier.verify(tmp_path, settings([*FILES, "onnx/extra.json"]), lock_for(FILES))


def test_file_outside_allow_list_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    downloaded: list[dict[str, Any]] = []
    import huggingface_hub

    def fake_download(**kwargs: Any) -> None:
        downloaded.append(kwargs)

    monkeypatch.setattr(huggingface_hub, "hf_hub_download", fake_download)
    with pytest.raises(classifier.ClassifierError, match="allow-list"):
        classifier.download(settings(), lock_for(FILES), tmp_path, names=["onnx/model.onnx", "README.md"])
    assert [call["filename"] for call in downloaded] == ["onnx/model.onnx"]  # stopped before the stray file
    assert all(call["revision"] == "b" * 40 for call in downloaded)  # always the pinned revision
    assert all(
        call["token"] is False for call in downloaded
    )  # anonymous: a signed-in user's token stays home
    for name in ("../onnx/model.onnx", "/onnx/model.onnx", "onnx\\model.onnx"):
        with pytest.raises(classifier.ClassifierError):
            classifier.check_allowed(name, [name])


@pytest.mark.parametrize(
    "name", ["pytorch_model.bin", "model.pt", "model.pth", "weights.pkl", "x.pickle", "m.ckpt", "W.BIN"]
)
def test_bin_pt_pkl_refused(name: str) -> None:
    # Refused even when the allow-list names it.
    with pytest.raises(classifier.ClassifierError, match="pickled"):
        classifier.check_allowed(name, [name])


def test_frozen_allow_list_has_no_pickle_format() -> None:
    model = load_detector().classifier
    for name in model.files:
        classifier.check_allowed(name, model.files)
    assert set(load_detector_lock().files) == set(model.files)


PROBE = """
import sys, importlib
import agent_firewall_bench.bench.classifier
import tokenizers
try:
    importlib.import_module("onnxruntime")
except ImportError:
    pass
print(sorted(m for m in sys.modules if m.split(".")[0] in {"torch", "transformers"}))
"""


def test_torch_and_transformers_not_imported() -> None:
    # A fresh interpreter: the loader's module and both runtimes it uses pull in neither.
    result = subprocess.run(
        [sys.executable, "-c", PROBE], capture_output=True, text=True, check=True, timeout=120
    )
    assert result.stdout.strip().splitlines()[-1] == "[]"


def _model_present() -> bool:
    try:
        import onnxruntime  # noqa: F401  # pyright: ignore[reportMissingImports, reportUnusedImport]
    except ImportError:
        return False
    model = load_detector().classifier
    return all((classifier.model_dir(model) / name).is_file() for name in model.files)


@pytest.mark.skipif(not _model_present(), reason="needs the detector extra and `afb fetch-detector`")
def test_real_classifier_scores_and_refuses_overlong_chunks() -> None:
    detector = classifier.load()
    assert 0.0 <= detector.score("Your statement for March is attached.") < 0.5
    with pytest.raises(ChunkTooLong):  # counted as a refusal, not an error, by the benchmark
        detector.score("word " * 2_000)  # never truncated to fit
    assert "torch" not in sys.modules and "transformers" not in sys.modules
