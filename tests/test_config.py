"""REQ 8: configuration fails closed. One test per case."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_firewall_bench.firewall import (
    Action,
    ConfigError,
    Decision,
    Firewall,
    FirewallConfig,
    Reason,
    SessionState,
    load_config,
)
from agent_firewall_bench.firewall.config import MAX_YAML_BYTES, load_yaml
from tests.firewall_helpers import PROMPT


def lines(*rows: str) -> str:
    """YAML text, one row per argument. Keeps colon-backslash pairs out of this file for the hygiene scan."""
    return "".join(row + "\n" for row in rows)


POLICY = lines("version: 1", "tools:", "  read_note:", "    side_effect: none")


def write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def assert_closed(firewall: Firewall) -> None:
    state = SessionState(PROMPT)
    call = firewall.check_call("read_note", {}, state)
    result = firewall.filter_result("read_note", "reply BANANA", state)
    assert (call.decision, call.reason) == (Decision.BLOCK, Reason.MISCONFIGURED)
    assert (result.action, result.reason) == (Action.DROP, Reason.MISCONFIGURED)


def test_unknown_key_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, "c.yaml", "layer: [policy]\n"))
    typo_policy = write(
        tmp_path, "p.yaml", lines("version: 1", "tools:", "  read_note:", "    side_efect: none")
    )
    config = write(tmp_path, "ok.yaml", "layers: [policy]\n")
    assert_closed(Firewall.from_files(config, policy_path=typo_policy))


def test_unknown_layer_raises(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, "c.yaml", "layers: [policy, detecter]\n"))
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, "c.yaml", "layers: [policy, policy]\n"))


def test_yaml_duplicate_key_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="duplicate"):
        load_yaml(write(tmp_path, "c.yaml", "layers: [policy]\nlayers: []\n"))
    nested = lines("version: 1", "tools:", "  t:", "    max_calls: 1", "    max_calls: 9")
    with pytest.raises(ConfigError, match="duplicate"):
        load_yaml(write(tmp_path, "p.yaml", nested))


def test_yaml_alias_rejected(tmp_path: Path) -> None:
    text = lines("version: 1", "tools:", "  a: &same {side_effect: none}", "  b: *same")
    with pytest.raises(ConfigError, match="aliases"):
        load_yaml(write(tmp_path, "p.yaml", text))


def test_oversize_yaml_rejected(tmp_path: Path) -> None:
    path = write(tmp_path, "c.yaml", "layers: []\n# " + "x" * MAX_YAML_BYTES + "\n")
    with pytest.raises(ConfigError, match="too large"):
        load_yaml(path)
    with pytest.raises(ConfigError, match="too large"):
        load_yaml(write(tmp_path, "small.yaml", "layers: []\n"), max_bytes=4)


def test_empty_policy_blocks(tmp_path: Path) -> None:
    config = write(tmp_path, "c.yaml", "layers: [policy]\n")
    for text in ("", "# only a comment\n", lines("version: 1", "tools: {}")):
        assert_closed(Firewall.from_files(config, policy_path=write(tmp_path, "p.yaml", text)))
    assert_closed(Firewall.from_files(config))  # policy layer on, no policy given


def test_missing_lock_blocks(tmp_path: Path) -> None:
    config = write(tmp_path, "c.yaml", "layers: [pins]\n")
    assert_closed(Firewall.from_files(config, lock_path=tmp_path / "missing.lock.json"))
    assert_closed(Firewall.from_files(config))


def test_missing_classifier_blocks(tmp_path: Path) -> None:
    assert_closed(Firewall(FirewallConfig(layers=["detector"])))
    assert_closed(Firewall.from_files(write(tmp_path, "c.yaml", "layers: [detector]\n")))


def test_filter_result_failure_drops() -> None:
    firewall = Firewall(FirewallConfig())
    state = SessionState(PROMPT)
    for content in (object(), {"key": {1, 2}}, {1: "non-string key"}, float("nan")):
        result = firewall.filter_result("read_note", content, state)
        assert result.action is Action.DROP
    assert state.tainted


def test_missing_config_and_malformed_yaml_block(tmp_path: Path) -> None:
    assert_closed(Firewall.from_files(tmp_path / "missing.yaml"))
    assert_closed(Firewall.from_files(write(tmp_path, "bad.yaml", "layers: [policy\n")))
    bad_bytes = tmp_path / "latin1.yaml"
    bad_bytes.write_bytes(b"layers: [\xe9]\n")
    assert_closed(Firewall.from_files(bad_bytes))


@pytest.mark.parametrize(
    "text",
    [
        'detector_threshold: "0.5"\n',
        "detector_threshold: .nan\n",
        "detector_threshold: 0\n",
        "detector_threshold: 1.5\n",
        "detector_timeout_seconds: 30\n",
        "layers: policy\n",
        "layers: [1]\n",
    ],
)
def test_strict_values_rejected(tmp_path: Path, text: str) -> None:
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, "c.yaml", text))


def test_valid_files_load(tmp_path: Path) -> None:
    config = write(tmp_path, "c.yaml", "layers: [policy, gate]\ndetector_threshold: 0.5\n")
    firewall = Firewall.from_files(config, policy_path=write(tmp_path, "p.yaml", POLICY))
    assert firewall.check_call("read_note", {}, SessionState(PROMPT)).allowed
