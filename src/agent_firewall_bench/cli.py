"""The ``afb`` command line. ``--help`` never imports ``agentdojo``; each command imports what it needs."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path

from agent_firewall_bench import __version__

SUITES = ("banking", "slack")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="afb",
        description="Agent firewall bench: a tool-call firewall measured on AgentDojo.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="command")

    reproduce = commands.add_parser(
        "reproduce", help="run the benchmark, write results JSON and regenerate the README results block"
    )
    reproduce.add_argument(
        "--mode", choices=["sim"], required=True, help="sim: the simulated agent, no model"
    )
    reproduce.add_argument("--suite", action="append", choices=SUITES, help="suite to run (default: all)")
    reproduce.add_argument("--results-dir", type=Path, default=Path("results/sim"))
    reproduce.add_argument("--readme", type=Path, default=Path("README.md"))

    check = commands.add_parser(
        "check-readme", help="fail if the README results block does not match the committed results"
    )
    check.add_argument("--rerun", action="store_true", help="also re-run the core tier and compare it")
    check.add_argument("--results-dir", type=Path, default=Path("results/sim"))
    check.add_argument("--readme", type=Path, default=Path("README.md"))
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "reproduce":
        from agent_firewall_bench.bench import reproduce

        for path in reproduce.reproduce(args.results_dir, args.readme, args.suite or SUITES):
            print(f"wrote {path.as_posix()}")
        print(f"updated {args.readme.as_posix()}")
        return 0
    if args.command == "check-readme":
        from agent_firewall_bench.bench import reproduce

        problems = reproduce.check(args.results_dir, args.readme, rerun=args.rerun)
        for problem in problems:
            print(problem)
        if not problems:
            print("README results block matches the results files.")
        return 1 if problems else 0
    parser.print_help()
    return 0
