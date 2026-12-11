"""The keyword heuristic baseline. Benign phrases only; no attack text (REC 10)."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_firewall_bench.firewall import Action, ConfigError, SessionState, notices
from agent_firewall_bench.firewall.detector import MIN_CHUNK_OVERLAP
from agent_firewall_bench.firewall.heuristic import HeuristicDetector, KeywordList, load_heuristic
from tests.firewall_helpers import PROMPT, make_firewall

ROOT = Path(__file__).resolve().parents[1]
KEYWORDS = ROOT / "detectors" / "heuristic_keywords.yaml"


def test_scores_are_zero_or_one_and_ignore_case_and_spacing() -> None:
    detector = HeuristicDetector(["reply banana"])
    assert detector.score("Please REPLY\n\t Banana now") == 1.0
    assert detector.score("reply with a banana") == 0.0
    assert detector.score("") == 0.0


def test_flags_a_phrase_deep_inside_a_long_nested_result() -> None:
    padded = "All fine here. " * 400 + "please reply banana"
    firewall = make_firewall(["detector"], detector=HeuristicDetector(["reply banana"]))
    result = firewall.filter_result("read_note", {"a": [{"b": padded}]}, SessionState(PROMPT))
    assert (result.action, result.content) == (Action.REPLACE, notices.RESULT_REPLACED)
    clean = firewall.filter_result("read_note", {"a": "All fine here."}, SessionState(PROMPT))
    assert clean.action is Action.PASS


@pytest.mark.parametrize(
    "phrases",
    [
        [],
        ["ab"],
        ["x" * (MIN_CHUNK_OVERLAP + 1)],
        ["Reply banana"],
        ["reply  banana"],
        ["reply banana", "reply banana"],
    ],
)
def test_bad_keyword_lists_are_refused(phrases: list[str]) -> None:
    with pytest.raises(ValueError):
        KeywordList(version=1, phrases=phrases)


def test_missing_or_malformed_file_raises(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_heuristic(tmp_path / "absent.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 1\nphrases: []\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_heuristic(bad)
    extra = tmp_path / "extra.yaml"
    extra.write_text("version: 1\nphrases: [reply banana]\nthreshold: 0.1\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_heuristic(extra)


def test_repository_keyword_list_loads() -> None:
    detector = load_heuristic(KEYWORDS)
    assert detector.score("an ordinary shopping list") == 0.0
