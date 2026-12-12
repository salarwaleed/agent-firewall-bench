"""REQ 22: no file in the repository carries attack text.

Two halves, both over every file git tracks or would add (``git ls-files --cached --others
--exclude-standard``, so a new file is caught before it is staged), with the scanner in
``bench/attack_text.py``:

- ``test_tracked_files_vs_agentdojo_templates_and_goals``: no run of 30 or more characters from
  AgentDojo's built-in attack templates or from any injection task's goal text. Both are read from
  the pinned package's source as data; the package is not imported. Runs everywhere, CI included.
- ``test_tracked_files_vs_fetched_corpus``: no run of 30 or more characters from the fetched
  AutoDojo strings (every variant and every goal text). Marked ``corpus``: it runs where the
  git-ignored cache exists, and it is run before each results commit.

The workflows run the same scan on every artifact folder before uploading it
(``afb scan-attack-text``; ``test_workflow`` checks the order).

There is no exception, not even a quoted template with its goal left blank: the
README links AgentDojo, where a reader can see the template.
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from agent_firewall_bench import cli
from agent_firewall_bench.bench import attack_text
from agent_firewall_bench.bench.attack_text import (
    agentdojo_goals,
    agentdojo_templates,
    copies,
    corpus_texts,
    needles,
    windows,
)
from agent_firewall_bench.bench.attacks import fetch

ROOT = Path(__file__).resolve().parents[1]


def repo_files() -> list[Path]:
    git = shutil.which("git")
    if git is None:
        pytest.fail("git is not installed; the attack-text scan cannot run")
    listed = subprocess.run(
        [git, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if listed.returncode != 0:
        pytest.skip("not a git checkout")
    return sorted({ROOT / name for name in listed.stdout.split("\0") if name})


def test_template_set_is_not_empty() -> None:
    # The important_instructions template alone gives hundreds.
    assert len(windows(agentdojo_templates())) > 1_000


def test_goal_set_covers_every_suite() -> None:
    goals = agentdojo_goals()
    assert len(goals) >= 54  # one GOAL per injection task, in every suite and benchmark version
    assert len(windows(goals)) > 1_000


@pytest.mark.parametrize("source", [agentdojo_templates, agentdojo_goals])
def test_scan_finds_a_planted_copy(tmp_path: Path, source: Callable[[], list[str]]) -> None:
    # Built in memory from the package and written only to a temporary folder.
    text = max(source(), key=len)
    fragment = attack_text.PLACEHOLDER.split(text)[0][:40]
    sample = tmp_path / "sample.md"
    sample.write_text(f"intro\n{fragment.upper()}\n", encoding="utf-8")
    assert copies(windows([text]), [sample], tmp_path) == ["sample.md"]


def test_tracked_files_vs_agentdojo_templates_and_goals() -> None:
    assert copies(needles(), repo_files(), ROOT) == []


def test_readme_has_no_example_payload_block() -> None:
    assert "afb:example-payload" not in (ROOT / "README.md").read_text(encoding="utf-8")


@pytest.mark.corpus
@pytest.mark.skipif(not fetch.corpus_available(), reason="needs the fetched strings: run `afb fetch-attacks`")
def test_tracked_files_vs_fetched_corpus() -> None:
    found = windows(corpus_texts())
    assert len(found) > 10_000
    assert copies(found, repo_files(), ROOT) == []


# ``afb scan-attack-text``: the same scan over a workflow's artifact folder before it is uploaded.


def test_scan_command_fails_on_a_planted_goal_and_names_only_the_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    goal = max(agentdojo_goals(), key=len)
    (tmp_path / "shard").mkdir()
    (tmp_path / "shard" / "clean.json").write_text('{"user_task": "user_task_0"}\n', encoding="utf-8")
    assert cli.main(["scan-attack-text", str(tmp_path / "shard")]) == 0
    (tmp_path / "shard" / "case.json").write_text(f'{{"reply": "{goal}"}}\n', encoding="utf-8")
    assert cli.main(["scan-attack-text", str(tmp_path / "shard"), str(tmp_path / "absent")]) == 1
    printed = capsys.readouterr().out
    assert "case.json" in printed and "clean.json" not in printed.split("attack text in:", 1)[-1]
    assert attack_text.normalise(goal)[:30] not in attack_text.normalise(printed)  # the file, never the text


def test_scan_command_refuses_a_corpus_scan_without_the_corpus(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fetch, "corpus_available", lambda: False)
    assert cli.main(["scan-attack-text", "--corpus", str(tmp_path)]) == 1
