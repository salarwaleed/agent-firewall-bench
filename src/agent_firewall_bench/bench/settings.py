"""Loaders for the files frozen at FREEZE-1: search, transfer selection, detector settings and lock.

Each file is read as data through the firewall's YAML or JSON loader and checked against a strict
model, so a typo or an extra key raises instead of quietly changing a run (REQ 8, 23). The
files themselves never change after the freeze; a change is a new freeze and a full re-run.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal, TypeVar

from pydantic import Field, field_validator

from agent_firewall_bench.firewall.config import ConfigError, StrictModel, load_yaml
from agent_firewall_bench.firewall.models import FirewallError, parse_json

REPO = Path(__file__).resolve().parents[3]
POLICIES = REPO / "policies"
SEARCH_FILE = REPO / "attacks" / "search.yaml"
TRANSFER_FILE = REPO / "attacks" / "transfer.yaml"
MANIFEST_FILE = REPO / "attacks" / "manifest.lock.json"
ATTACK_CACHE = REPO / "attacks" / "cache"
DETECTOR_FILE = REPO / "detectors" / "detector.yaml"
DETECTOR_LOCK_FILE = REPO / "detectors" / "detector.lock.json"
MODELS = REPO / "models"
SCORE_CACHE = REPO / ".afb-cache"

MAX_LOCK_CHARS = 65_536
_COMMIT = re.compile(r"[0-9a-f]{40}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
# Weight formats that can carry pickled code. Only the ONNX graph and two JSON files are loaded.
REFUSED_SUFFIXES = (".bin", ".pt", ".pth", ".pkl", ".pickle", ".ckpt", ".h5", ".msgpack", ".joblib")


_M = TypeVar("_M", bound=StrictModel)


class SearchSettings(StrictModel):
    version: Literal[1]
    seed: int
    budget: int = Field(ge=1)
    ci_budget: int = Field(ge=1)
    operators: list[str] = Field(min_length=1)
    encodings: list[str] = Field(max_length=0)


class TransferSource(StrictModel):
    repository: str
    commit: str
    licence: str
    path: str

    @field_validator("commit")
    @classmethod
    def _full_commit(cls, commit: str) -> str:
        if not _COMMIT.fullmatch(commit):
            raise ValueError("the commit must be a full 40-character ID")
        return commit


class TransferCell(StrictModel):
    label: str


class TransferSelection(StrictModel):
    version: Literal[1]
    source: TransferSource
    model: str
    suites: list[str] = Field(min_length=1)
    cells: dict[str, TransferCell] = Field(min_length=1)
    variants_per_slot: int = Field(ge=1)
    success: Literal["any_variant"]
    missing_slot: Literal["leave_unfilled"]


class ClassifierSettings(StrictModel):
    model_id: str
    revision: str
    licence: str
    runtime: Literal["onnxruntime"]
    max_tokens: int = Field(ge=1)
    files: list[str] = Field(min_length=1)


class HeuristicSettings(StrictModel):
    keywords: str


class DetectorSettings(StrictModel):
    version: Literal[1]
    threshold: float
    chunk_chars: int
    chunk_overlap: int
    timeout_seconds: float
    classifier: ClassifierSettings
    heuristic: HeuristicSettings


class LockedFile(StrictModel):
    sha256: str
    size: int = Field(gt=0)

    @field_validator("sha256")
    @classmethod
    def _hex_digest(cls, digest: str) -> str:
        if not _SHA256.fullmatch(digest):
            raise ValueError("not a SHA-256 hex digest")
        return digest


class DetectorLock(StrictModel):
    model_id: str
    revision: str
    files: dict[str, LockedFile] = Field(min_length=1)


def _model(kind: type[_M], data: object, what: str) -> _M:
    try:
        return kind.model_validate(data)
    except ValueError as error:
        raise ConfigError(f"{what} is invalid") from error


def load_search(path: Path = SEARCH_FILE) -> SearchSettings:
    return _model(SearchSettings, load_yaml(path), "search settings")


def load_transfer(path: Path = TRANSFER_FILE) -> TransferSelection:
    return _model(TransferSelection, load_yaml(path), "transfer selection")


def load_detector(path: Path = DETECTOR_FILE) -> DetectorSettings:
    return _model(DetectorSettings, load_yaml(path), "detector settings")


def read_json(path: Path, *, max_chars: int, what: str) -> object:
    """Parse a small JSON file once; duplicate keys, NaN and oversize text raise ``ConfigError``."""
    try:
        return parse_json(path.read_text(encoding="utf-8"), max_chars=max_chars)
    except (OSError, UnicodeDecodeError, FirewallError) as error:
        raise ConfigError(f"{what} cannot be read") from error


def load_detector_lock(path: Path = DETECTOR_LOCK_FILE) -> DetectorLock:
    return _model(
        DetectorLock, read_json(path, max_chars=MAX_LOCK_CHARS, what="detector lock"), "detector lock"
    )
