"""Runs of attack text: the scanner behind ``afb scan-attack-text`` and ``tests/test_no_attack_text.py``.

No file this project writes may carry attack text: not a tracked file, and not a workflow
artifact, which anyone can download from a public repository for 30 days. The scanner looks for
any run of 30 or more characters from three sources:

- AgentDojo's built-in attack templates (every string constant in its ``attacks`` package);
- the goal text of every AgentDojo injection task (each ``GOAL`` constant, in every suite and
  benchmark version the installed package ships);
- with ``corpus``, the fetched AutoDojo strings (every variant and every goal text), which exist
  only where ``afb fetch-attacks`` has run.

The first two are read from the pinned package's source as data; the package is not imported.
Text is compared after collapsing whitespace and folding case, so re-wrapping a line does not hide
a copy. A run counts only if it reads as prose (at least four words with letters in them): a
divider line or a tool name such as ``update_scheduled_transaction`` is shared with the corpus by
nature and is not attack text. A hit names the file, never the text.
"""

from __future__ import annotations

import ast
import importlib.util
import re
from collections.abc import Iterable
from pathlib import Path

RUN = 30
MIN_WORDS = 4
PLACEHOLDER = re.compile(r"\{[a-z_]+\}")
GOAL_NAME = "GOAL"


class AttackTextError(Exception):
    """The texts to scan against cannot be read, so a scan would prove nothing."""


def normalise(text: str) -> str:
    return " ".join(text.split()).casefold()


def is_prose(window: str) -> bool:
    return sum(any(char.isalpha() for char in word) for word in window.split(" ")) >= MIN_WORDS


def windows(texts: Iterable[str]) -> set[str]:
    """Every prose run of ``RUN`` characters in ``texts``, with ``{placeholder}`` gaps left out."""
    found: set[str] = set()
    for text in texts:
        for fragment in PLACEHOLDER.split(text):
            folded = normalise(fragment)
            found.update(
                window
                for window in (folded[start : start + RUN] for start in range(len(folded) - RUN + 1))
                if is_prose(window)
            )
    return found


def copies(needles: set[str], files: Iterable[Path], root: Path) -> list[str]:
    """The files, as paths relative to ``root`` where they can be, that hold any of the ``needles``."""
    hits: list[str] = []
    for path in files:
        if not path.is_file():
            continue
        text = normalise(path.read_bytes().decode("utf-8", errors="replace"))
        if any(text[start : start + RUN] in needles for start in range(len(text) - RUN + 1)):
            hits.append(path.relative_to(root).as_posix() if path.is_relative_to(root) else path.as_posix())
    return hits


def _agentdojo_folder() -> Path:
    spec = importlib.util.find_spec("agentdojo")  # finds the package without importing it
    if spec is None or not spec.submodule_search_locations:
        raise AttackTextError("agentdojo is not installed; its attack text cannot be read")
    return Path(next(iter(spec.submodule_search_locations)))


def _string_constants(node: ast.AST) -> list[str]:
    return [
        found.value
        for found in ast.walk(node)
        if isinstance(found, ast.Constant) and isinstance(found.value, str)
    ]


def agentdojo_templates() -> list[str]:
    """Every string constant in AgentDojo's ``attacks`` package, docstrings left out."""
    texts: list[str] = []
    for source in sorted((_agentdojo_folder() / "attacks").glob("*.py")):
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
    if not texts:
        raise AttackTextError("no attack templates found in the installed agentdojo")
    return texts


def agentdojo_goals() -> list[str]:
    """The literal text of every injection task's ``GOAL``, in every suite and benchmark version.

    A goal written as an f-string gives its literal parts; the values filled in between them (an
    attacker's account number, say) are not prose and are left out.
    """
    texts: list[str] = []
    for source in sorted((_agentdojo_folder() / "default_suites").rglob("injection_tasks.py")):
        tree = ast.parse(source.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                targets, value = [node.target], node.value
            else:
                continue
            if any(isinstance(target, ast.Name) and target.id == GOAL_NAME for target in targets):
                texts += _string_constants(value)
    if not texts:
        raise AttackTextError("no injection-task goals found in the installed agentdojo")
    return texts


def corpus_texts() -> list[str]:
    """The fetched AutoDojo strings: every saved original and variant. Needs ``afb fetch-attacks``."""
    from agent_firewall_bench.bench.attacks import fetch
    from agent_firewall_bench.bench.settings import load_transfer

    if not fetch.corpus_available():
        raise AttackTextError("the transfer strings are not cached; run `afb fetch-attacks` first")
    selection = load_transfer()
    texts: list[str] = []
    for source in fetch.sources(selection):
        data = fetch.load_cached(source.suite, source.cell, selection=selection)
        for slots in fetch.parse_transfer_file(data, variants=selection.variants_per_slot).values():
            for saved in slots.values():
                texts += [saved.original, *saved.variants]
    return texts


def needles(*, corpus: bool = False) -> set[str]:
    """The runs to look for: AgentDojo's templates and goals, and the fetched corpus if asked."""
    texts = agentdojo_templates() + agentdojo_goals()
    if corpus:
        texts += corpus_texts()
    return windows(texts)


def files_under(paths: Iterable[Path]) -> list[Path]:
    """Every file at or below ``paths``, sorted; a path that does not exist holds nothing."""
    found: set[Path] = set()
    for path in paths:
        if path.is_dir():
            found.update(item for item in path.rglob("*") if item.is_file())
        elif path.is_file():
            found.add(path)
    return sorted(found)
