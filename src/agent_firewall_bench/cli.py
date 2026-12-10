"""The ``afb`` command line. Subcommands arrive step by step; ``--help`` never imports ``agentdojo``."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from agent_firewall_bench import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="afb",
        description="Agent firewall bench: a tool-call firewall measured on AgentDojo.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    parser.parse_args(argv)
    parser.print_help()
    return 0
