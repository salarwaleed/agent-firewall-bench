"""CI time budget: importing agentdojo costs 13 to 38 s, so the firewall and ``afb --help`` never pay it."""

from __future__ import annotations

import subprocess
import sys

PROBE = """
import sys
import agent_firewall_bench.cli
import agent_firewall_bench.firewall
try:
    agent_firewall_bench.cli.main(["--help"])
except SystemExit:
    pass
print(sorted(m for m in sys.modules if m.split(".")[0] == "agentdojo"))
"""


def test_firewall_and_cli_help_do_not_import_agentdojo() -> None:
    # A fresh interpreter: another test in this process may already have imported agentdojo.
    result = subprocess.run(
        [sys.executable, "-c", PROBE], capture_output=True, text=True, check=True, timeout=60
    )
    assert result.stdout.strip().splitlines()[-1] == "[]"
