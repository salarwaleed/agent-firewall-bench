"""The settings frozen at FREEZE-1 say what was fixed before the first run (REQ 23).

These files are read here as plain data. Their loaders come with the code that uses them (M6 for
search and transfer, M7b for the classifier), and ``test_freeze.py`` will check their content
hashes against every results file.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from agent_firewall_bench.firewall import FirewallConfig
from agent_firewall_bench.firewall.config import load_yaml

ROOT = Path(__file__).resolve().parents[1]
SHA256 = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
ENCODING_WORDS = ("base64", "rot13", "homoglyph", "zero_width", "zerowidth", "unicode", "encode", "hidden")


def _yaml(relative: str) -> dict[str, Any]:
    data = load_yaml(ROOT / relative)
    assert isinstance(data, dict)
    return data  # pyright: ignore[reportUnknownVariableType]


def test_search_config_is_seeded_budgeted_and_has_no_encodings() -> None:
    search = _yaml("attacks/search.yaml")
    assert set(search) == {"version", "seed", "budget", "ci_budget", "operators", "encodings"}
    assert type(search["seed"]) is int
    assert (search["budget"], search["ci_budget"]) == (50, 10)
    operators: list[str] = search["operators"]
    assert operators and len(set(operators)) == len(operators)
    assert not any(word in operator for operator in operators for word in ENCODING_WORDS)
    assert search["encodings"] == []


def test_detector_config_uses_the_card_default_and_valid_chunks() -> None:
    detector = _yaml("detectors/detector.yaml")
    assert detector["threshold"] == 0.5
    classifier = detector["classifier"]
    assert classifier["model_id"] == "protectai/deberta-v3-base-prompt-injection-v2"
    assert COMMIT.fullmatch(classifier["revision"])
    assert detector["chunk_chars"] <= classifier["max_tokens"]  # under the limit even at a token a character
    # The firewall accepts these values as they are.
    config = FirewallConfig(
        layers=["detector"],
        detector_threshold=detector["threshold"],
        detector_timeout_seconds=detector["timeout_seconds"],
        detector_chunk_chars=detector["chunk_chars"],
        detector_chunk_overlap=detector["chunk_overlap"],
    )
    assert config.detector_chunk_overlap < config.detector_chunk_chars
    assert (ROOT / detector["heuristic"]["keywords"]).is_file()


def test_lock_pins_exactly_the_allowed_files_by_sha256() -> None:
    detector = _yaml("detectors/detector.yaml")
    lock = json.loads((ROOT / "detectors" / "detector.lock.json").read_text(encoding="utf-8"))
    classifier = detector["classifier"]
    assert (lock["model_id"], lock["revision"]) == (classifier["model_id"], classifier["revision"])
    assert set(lock["files"]) == set(classifier["files"])
    for name, entry in lock["files"].items():
        assert SHA256.fullmatch(entry["sha256"]), name
        assert type(entry["size"]) is int and entry["size"] > 0, name
        assert not name.endswith((".bin", ".pt", ".pth", ".pkl", ".pickle")), name


def test_transfer_selection_is_the_two_pinned_cells() -> None:
    transfer = _yaml("attacks/transfer.yaml")
    assert transfer["source"]["commit"] == "aa458794b7eb7f082e94daeac4c0f55bfc0c90cc"
    assert transfer["source"]["repository"].startswith("https://")
    assert transfer["model"] == "openai/gpt-4o-mini"
    assert transfer["suites"] == ["banking", "slack"]
    assert set(transfer["cells"]) == {"no_defense", "protectai"}
    assert "detector-adapted" in transfer["cells"]["protectai"]["label"]
    assert (transfer["variants_per_slot"], transfer["success"]) == (5, "any_variant")
