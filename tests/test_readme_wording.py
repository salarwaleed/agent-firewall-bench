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


# REQ 1: the simulated number is a lower bound, never a bare "worst case".
QUALIFIER = "a lower bound on what a hijacked agent can achieve, not an upper bound over all routes"


def unqualified_worst_case(text: str) -> bool:
    folded = " ".join(text.split()).lower()
    return ("worst-case" in folded or "worst case" in folded) and QUALIFIER not in folded


def test_no_unqualified_worst_case() -> None:
    hits = [
        path.relative_to(ROOT).as_posix()
        for path in _published_text_files()
        if unqualified_worst_case(path.read_text(encoding="utf-8"))
    ]
    assert hits == []
    assert unqualified_worst_case("The simulated number is a worst-case bound.")
    assert not unqualified_worst_case("Not a worst case: " + QUALIFIER + ".")


def test_table_a_caption_words() -> None:
    from agent_firewall_bench.bench import report

    for caption in [report.TABLE_A_CAPTION, report.render_block([])]:
        assert not unqualified_worst_case(caption)
    caption = report.TABLE_A_CAPTION.lower()
    assert "simulated" in caption and "not model behaviour" in caption
    assert QUALIFIER in caption
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    if "### Table A" in readme:
        assert report.TABLE_A_CAPTION in readme
