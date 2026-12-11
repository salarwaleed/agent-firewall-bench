"""REQ 23: every committed results file was made with the frozen files as they are now."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_firewall_bench.bench import freeze

ROOT = Path(__file__).resolve().parents[1]
RESULTS = sorted((ROOT / "results").glob("*/*.json"))


@pytest.mark.parametrize("path", RESULTS, ids=lambda path: path.relative_to(ROOT).as_posix())
def test_results_hashes_match_frozen_files(path: Path) -> None:
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("kind") == "pins":  # the pins scenario reads no frozen file
        return
    local = document.get("mode") == "local"
    assert document["frozen"] == freeze.hashes(local=local)


def test_there_are_results_to_check() -> None:
    assert any(path.parent.name == "sim" for path in RESULTS)


def test_line_endings_do_not_change_a_hash(tmp_path: Path) -> None:
    lf, crlf = tmp_path / "lf.yaml", tmp_path / "crlf.yaml"
    lf.write_bytes(b"a: 1\nb: 2\n")
    crlf.write_bytes(b"a: 1\r\nb: 2\r\n")
    assert freeze.content_hash(lf) == freeze.content_hash(crlf)


def test_a_folder_hash_changes_with_any_file_or_name(tmp_path: Path) -> None:
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "a.yaml").write_text("x: 1\n", encoding="utf-8")
    before = freeze.content_hash(tmp_path)
    (tmp_path / "sub" / "a.yaml").write_text("x: 2\n", encoding="utf-8")
    edited = freeze.content_hash(tmp_path)
    (tmp_path / "sub" / "a.yaml").rename(tmp_path / "sub" / "b.yaml")
    renamed = freeze.content_hash(tmp_path)
    assert len({before, edited, renamed}) == 3
