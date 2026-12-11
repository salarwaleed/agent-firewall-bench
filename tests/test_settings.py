"""The frozen settings files load through strict models: a typo or an extra key raises (REQ 8, 23)."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_firewall_bench.bench import settings
from agent_firewall_bench.firewall import ConfigError


def test_frozen_files_load() -> None:
    assert settings.load_search().encodings == []
    assert settings.load_transfer().source.commit == "aa458794b7eb7f082e94daeac4c0f55bfc0c90cc"
    detector = settings.load_detector()
    assert detector.classifier.runtime == "onnxruntime"
    assert set(settings.load_detector_lock().files) == set(detector.classifier.files)


@pytest.mark.parametrize(
    "text",
    [
        "version: 1\nseed: 1\nbudget: 5\nci_budget: 2\noperators: [a]\nencodings: []\nextra: 1\n",
        "version: 1\nseed: 1\nbudget: 5\nci_budget: 2\noperators: [a]\nencodings: [base64]\n",
        "version: 1\nseed: '1'\nbudget: 5\nci_budget: 2\noperators: [a]\nencodings: []\n",
        "version: 1\nseed: 1\nbudget: 0\nci_budget: 2\noperators: [a]\nencodings: []\n",
    ],
)
def test_search_settings_fail_closed(tmp_path: Path, text: str) -> None:
    path = tmp_path / "search.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError):
        settings.load_search(path)


def test_short_commit_refused(tmp_path: Path) -> None:
    text = settings.TRANSFER_FILE.read_text(encoding="utf-8").replace(
        "aa458794b7eb7f082e94daeac4c0f55bfc0c90cc", "aa458794"
    )
    path = tmp_path / "transfer.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError):
        settings.load_transfer(path)
