"""The pins scenario on each suite's real tool list: every step gives its one right answer (REQ 16, 17)."""

from __future__ import annotations

import pytest

from agent_firewall_bench.bench import pins_scenario
from agent_firewall_bench.bench.runner import SUITES


@pytest.mark.parametrize("suite", SUITES)
def test_every_step_holds(suite: str) -> None:
    result = pins_scenario.run(suite)
    assert result["label"] == "deterministic check, not a rate"
    assert len(result["checks"]) == 9 and result["tools"] > 2
    assert [check["step"] for check in result["checks"] if not check["passed"]] == []
    assert {check["expected_allowed"] for check in result["checks"]} == {True, False}


def test_entries_have_the_mcp_shape() -> None:
    entries = pins_scenario.tools_list("banking")
    assert all(set(entry) == {"name", "description", "inputSchema"} for entry in entries)
    assert [entry["name"] for entry in entries] == sorted(entry["name"] for entry in entries)
