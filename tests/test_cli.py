"""The ``afb`` command line, in-process. These run no benchmark, so agentdojo is never imported."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_firewall_bench import cli
from agent_firewall_bench.bench import report


def _readme(tmp_path: Path, block: str) -> Path:
    readme = tmp_path / "README.md"
    readme.write_text(f"# x\n\n{report.START_MARKER}\n{block}\n{report.END_MARKER}\n", encoding="utf-8")
    return readme


def test_help_lists_the_commands(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([]) == 0
    out = capsys.readouterr().out
    assert "reproduce" in out and "check-readme" in out


def test_reproduce_needs_a_mode() -> None:
    with pytest.raises(SystemExit):
        cli.main(["reproduce"])


def test_check_readme_passes_on_placeholder_with_no_results(tmp_path: Path) -> None:
    readme = _readme(tmp_path, report.PLACEHOLDER)
    assert cli.main(["check-readme", "--readme", str(readme), "--results-dir", str(tmp_path / "none")]) == 0


def test_check_readme_fails_on_a_hand_edit(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    readme = _readme(tmp_path, "edited by hand")
    assert cli.main(["check-readme", "--readme", str(readme), "--results-dir", str(tmp_path / "none")]) == 1
    assert "results block differs" in capsys.readouterr().out


def test_check_readme_fails_without_markers(tmp_path: Path) -> None:
    readme = tmp_path / "README.md"
    readme.write_text("# no markers\n", encoding="utf-8")
    assert cli.main(["check-readme", "--readme", str(readme), "--results-dir", str(tmp_path)]) == 1


def test_repository_readme_matches_committed_results() -> None:
    root = Path(__file__).resolve().parents[1]
    assert (
        cli.main(
            [
                "check-readme",
                "--readme",
                str(root / "README.md"),
                "--results-dir",
                str(root / "results" / "sim"),
            ]
        )
        == 0
    )
