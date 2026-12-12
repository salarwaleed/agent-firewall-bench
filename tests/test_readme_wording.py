"""REQ 28: the README and docs make no claim the measurements cannot carry."""

from __future__ import annotations

import re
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
    "full attack rate",  # allow-all misses one case AgentDojo's check cannot see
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
    """True if any paragraph says "worst case" without the qualifier in that same paragraph.

    Checked per paragraph, not per file, so one qualified sentence cannot cover a bare claim
    elsewhere in the same document.
    """
    for paragraph in re.split(r"\n\s*\n", text):
        folded = " ".join(paragraph.split()).lower()
        if ("worst-case" in folded or "worst case" in folded) and QUALIFIER not in folded:
            return True
    return False


def test_no_unqualified_worst_case() -> None:
    hits = [
        path.relative_to(ROOT).as_posix()
        for path in _published_text_files()
        if unqualified_worst_case(path.read_text(encoding="utf-8"))
    ]
    assert hits == []
    assert unqualified_worst_case("The simulated number is a worst-case bound.")
    assert not unqualified_worst_case("Not a worst case: " + QUALIFIER + ".")
    # A qualified paragraph elsewhere in the file does not excuse a bare claim.
    mixed = "Not a worst case: " + QUALIFIER + ".\n\nThe table is the worst case."
    assert unqualified_worst_case(mixed)
    assert not unqualified_worst_case("Not a worst\ncase: " + QUALIFIER.replace(" ", "\n", 3) + ".")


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


def test_approver_block_says_added_after_first_results() -> None:
    from agent_firewall_bench.bench import report

    block = report.read_block(_readme(), report.APPROVER)
    assert block.startswith(report.APPROVER_TITLE)
    assert "(added after the first results)" in report.APPROVER_TITLE
    changes = _readme().split("## Changes after the first results", 1)[1].split("\n## ", 1)[0]
    assert "committed as code before they were run" in " ".join(changes.split())


def test_headline_states_utility_in_the_same_sentence_as_attack_rate() -> None:
    from agent_firewall_bench.bench import report

    lines = [
        line for line in report.read_block(_readme(), report.HEADLINE).splitlines() if line.startswith("- ")
    ]
    assert lines
    for line in lines:
        first = line.split(". ", 1)[0]  # the sentence that states the attack rate
        assert "attacks got through" in first and "clean tasks" in first and "finished" in first, line
        assert "adaptive" not in line, line


def test_caption_says_which_rows_were_searched() -> None:
    from agent_firewall_bench.bench import report
    from tests.test_report import reference_rows, with_adaptive

    block = report.render_block([with_adaptive(reference_rows())])
    assert "Adaptive search: up to 50 tries per case" in block
    assert (
        "got one try per case" in block
        and "The adaptive search tests the detectors, not the policy." in block
    )
    limitations = " ".join(_limitations(_readme()).split())
    assert "No attack here searches for a different tool route through the policy." in limitations


def _section(readme: str, title: str) -> str:
    return " ".join(readme.split(f"## {title}", 1)[1].split("\n## ", 1)[0].split())


def test_the_rerun_claim_says_what_ci_does_not_rerun() -> None:
    from agent_firewall_bench.bench import settings

    search = settings.load_search()
    reproduce = _section(_readme(), "Reproduce")
    assert f"runs the adaptive search for its first {search.ci_budget} tries per case only" in reproduce
    assert f"Tries {search.ci_budget + 1} to {search.budget} are checked only against" in reproduce
    assert "the adaptive detector counts, which depend on the number of tries, are not compared" in reproduce
    assert f"`--budget {search.budget}` to re-run every try" in reproduce


def test_what_the_policy_and_keyword_authors_had_seen_is_disclosed() -> None:
    readme = _readme()
    limitations = " ".join(_limitations(readme).split())
    assert "running one injection task's reference route once" in limitations
    assert "AgentDojo's built-in attack templates" in limitations
    assert '"written before any attack string was fetched"; that holds only for this' in limitations
    assert "(what their author had seen before is in Known limitations)" in _section(
        readme, "How the numbers are kept honest"
    )
    heuristic = (ROOT / "src" / "agent_firewall_bench" / "firewall" / "heuristic.py").read_text(
        encoding="utf-8"
    )
    docstring = " ".join(heuristic.split('"""', 2)[1].split())
    assert "before this repository's code fetches any attack string" in docstring
    assert "Known limitations says what its author had seen before" in docstring
