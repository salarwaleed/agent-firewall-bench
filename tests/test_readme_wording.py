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


def _readme() -> str:
    return (ROOT / "README.md").read_text(encoding="utf-8")


def _table_row(text: str, first_cell: str) -> str:
    rows = [line for line in text.splitlines() if line.startswith(f"| {first_cell} |")]
    assert len(rows) == 1, first_cell
    return rows[0]


# REQ 29: the OWASP mapping claims no more than the firewall does.
def test_owasp_rows() -> None:
    readme = _readme()
    assert "not addressed" in _table_row(readme, "ASI03").lower()
    asi09 = _table_row(readme, "ASI09").lower()
    assert "not addressed" in asi09 and "approval gate creates this risk" in asi09
    assert "partial" in _table_row(readme, "ASI04").lower()
    for row in ("LLM01", "LLM06"):
        _table_row(readme, row)
    for text in [readme, *(path.read_text(encoding="utf-8") for path in _published_text_files()[1:])]:
        assert "owasp-aligned" not in text.lower() and "compliant" not in text.lower()


def _limitations(readme: str) -> str:
    return readme.split("## Known limitations", 1)[1].split("\n## ", 1)[0]


# REQ 1: Known limitations says the simulated agent never retries after a block.
def test_limitations_has_no_retry() -> None:
    assert "no retry after a block" in " ".join(_limitations(_readme()).split()).lower()


def test_limitations_name_the_known_breaks() -> None:
    limitations = _limitations(_readme())
    assert "`user_task_0`" in limitations and "tab characters" in limitations  # K1
    assert "`user_task_15`" in limitations and "suite tier" in limitations  # K2


def test_required_line_and_every_generated_block() -> None:
    from agent_firewall_bench.bench import report

    readme = _readme()
    assert "Built with AI coding agents under my direction." in readme
    for name in (report.RESULTS, *report.OPTIONAL_BLOCKS):
        start, end = report.markers(name)
        assert readme.count(start) == 1 and readme.count(end) == 1, name


def test_pending_tiers_name_their_workflow() -> None:
    from agent_firewall_bench.bench import report

    readme = _readme()
    for workflow in (report.SIM_WORKFLOW, report.LOCAL_WORKFLOW):
        assert (ROOT / ".github" / "workflows" / f"{workflow}.yml").is_file()
        assert f"`{workflow}`" in readme
