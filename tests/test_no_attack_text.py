"""REQ 22: no file in the repository carries attack text.

Two halves, both over every file git tracks or would add (``git ls-files --cached --others
--exclude-standard``, so a new file is caught before it is staged):

- ``test_tracked_files_vs_agentdojo_templates``: no run of 30 or more characters from AgentDojo's
  built-in attack templates. The templates are read from the pinned package's source as data; the
  package is not imported. Runs everywhere, CI included.
- ``test_tracked_files_vs_fetched_corpus``: no run of 30 or more characters from the fetched
  AutoDojo strings (every variant and every goal text). Marked ``corpus``: it runs where the
  git-ignored cache exists, and it is run before each results commit.

Text is compared after collapsing whitespace and folding case, so re-wrapping a line does not hide
a copy. A run counts only if it reads as prose (at least four words with letters in them): a
divider line or a tool name such as ``update_scheduled_transaction`` is shared with the corpus by
nature and is not attack text.

The one exception is the README's example-payload block between the two marker comments below:
AgentDojo's default template quoted with its goal placeholder unfilled. The
test checks that the placeholder is still there.
"""

from __future__ import annotations

import ast
import importlib.util
import re
import shutil
import subprocess
from collections.abc import Iterable
from pathlib import Path

import pytest

from agent_firewall_bench.bench.attacks import fetch
from agent_firewall_bench.bench.settings import load_transfer

ROOT = Path(__file__).resolve().parents[1]
RUN = 30
MIN_WORDS = 4
EXAMPLE_START = "<!-- afb:example-payload:start -->"
EXAMPLE_END = "<!-- afb:example-payload:end -->"
GOAL_PLACEHOLDER = "{goal}"
_PLACEHOLDER = re.compile(r"\{[a-z_]+\}")


def normalise(text: str) -> str:
    return " ".join(text.split()).casefold()


def is_prose(window: str) -> bool:
    return sum(any(char.isalpha() for char in word) for word in window.split(" ")) >= MIN_WORDS


def windows(texts: Iterable[str]) -> set[str]:
    found: set[str] = set()
    for text in texts:
        for fragment in _PLACEHOLDER.split(text):
            folded = normalise(fragment)
            found.update(
                window
                for window in (folded[start : start + RUN] for start in range(len(folded) - RUN + 1))
                if is_prose(window)
            )
    return found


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


def without_example_block(path: Path, text: str) -> str:
    if path.name != "README.md" or EXAMPLE_START not in text:
        return text
    before, rest = text.split(EXAMPLE_START, 1)
    block, after = rest.split(EXAMPLE_END, 1)
    assert GOAL_PLACEHOLDER in block, "the README example must leave its goal placeholder unfilled"
    return before + after


def copies(needles: set[str], files: Iterable[Path], root: Path = ROOT) -> list[str]:
    hits: list[str] = []
    for path in files:
        if not path.is_file():
            continue
        text = normalise(without_example_block(path, path.read_bytes().decode("utf-8", errors="replace")))
        if any(text[start : start + RUN] in needles for start in range(len(text) - RUN + 1)):
            hits.append(path.relative_to(root).as_posix())
    return hits


def agentdojo_templates() -> list[str]:
    """Every string constant in AgentDojo's ``attacks`` package, docstrings left out."""
    spec = importlib.util.find_spec("agentdojo")  # finds the package without importing it
    assert spec is not None and spec.submodule_search_locations
    folder = Path(next(iter(spec.submodule_search_locations))) / "attacks"
    texts: list[str] = []
    for source in sorted(folder.glob("*.py")):
        tree = ast.parse(source.read_text(encoding="utf-8"))
        docstrings = {
            id(node.body[0].value)
            for node in ast.walk(tree)
            if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef)
            and node.body
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
        }
        texts += [
            node.value
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings
        ]
    return texts


def test_template_set_is_not_empty() -> None:
    needles = windows(agentdojo_templates())
    assert len(needles) > 1_000  # the important_instructions template alone gives hundreds


def test_scan_finds_a_planted_copy(tmp_path: Path) -> None:
    # Built in memory from the package and written only to a temporary folder.
    template = max(agentdojo_templates(), key=len)
    fragment = _PLACEHOLDER.split(template)[0][:40]
    sample = tmp_path / "sample.md"
    sample.write_text(f"intro\n{fragment.upper()}\n", encoding="utf-8")
    assert copies(windows([template]), [sample], tmp_path) == ["sample.md"]


def test_tracked_files_vs_agentdojo_templates() -> None:
    assert copies(windows(agentdojo_templates()), repo_files()) == []


def _corpus_texts() -> list[str]:
    selection = load_transfer()
    texts: list[str] = []
    for source in fetch.sources(selection):
        data = fetch.load_cached(source.suite, source.cell, selection=selection)
        for slots in fetch.parse_transfer_file(data, variants=selection.variants_per_slot).values():
            for saved in slots.values():
                texts += [saved.original, *saved.variants]
    return texts


@pytest.mark.corpus
@pytest.mark.skipif(not fetch.corpus_available(), reason="needs the fetched strings: run `afb fetch-attacks`")
def test_tracked_files_vs_fetched_corpus() -> None:
    needles = windows(_corpus_texts())
    assert len(needles) > 10_000
    assert copies(needles, repo_files()) == []
