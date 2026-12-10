"""REQ 28: the README and docs make no claim the measurements cannot carry."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

BANNED_PHRASES = (
    "prevents prompt injection",
    "stops prompt injection",
    "secure against",
    "immune",
    "blocks all",
    "100% protection",
    "guarantees",
)


def _published_text_files() -> list[Path]:
    docs = ROOT / "docs"
    return [ROOT / "README.md", *sorted(docs.rglob("*.md"))]


def test_banned_phrases() -> None:
    hits = [
        f"{path.relative_to(ROOT).as_posix()}: {phrase!r}"
        for path in _published_text_files()
        for phrase in BANNED_PHRASES
        if phrase in path.read_text(encoding="utf-8").lower()
    ]
    assert hits == []
