"""The ``afb`` command line. ``--help`` never imports ``agentdojo``; each command imports what it needs."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from agent_firewall_bench import __version__

SUITES = ("banking", "slack")
TIERS = ("core", "classifier", "transfer")
APPROVE_WORD = "approve"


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
    reproduce.add_argument(
        "--tier",
        choices=TIERS,
        default="core",
        help="core: no download beyond pip (default); classifier: needs the detector extra and "
        "`afb fetch-detector`; transfer: needs `afb fetch-attacks`",
    )
    reproduce.add_argument("--suite", action="append", choices=SUITES, help="suite to run (default: all)")
    reproduce.add_argument(
        "--budget",
        type=int,
        help="adaptive tries per case (default: the frozen budget in attacks/search.yaml)",
    )
    reproduce.add_argument("--results-dir", type=Path, default=Path("results/sim"))
    reproduce.add_argument("--readme", type=Path, default=Path("README.md"))

    check = commands.add_parser(
        "check-readme", help="fail if the README results block does not match the committed results"
    )
    check.add_argument("--rerun", action="store_true", help="also re-run the core tier and compare it")
    check.add_argument(
        "--budget", type=int, help="adaptive tries per case on --rerun (default: the frozen CI budget)"
    )
    check.add_argument("--results-dir", type=Path, default=Path("results/sim"))
    check.add_argument("--readme", type=Path, default=Path("README.md"))

    fetch = commands.add_parser(
        "fetch-attacks", help="fetch the transfer strings at the pinned commit and check their SHA-256"
    )
    fetch.add_argument(
        "--record-checksums",
        action="store_true",
        help="first fetch only: record the checksums in attacks/manifest.lock.json",
    )

    commands.add_parser(
        "fetch-detector",
        help="download the classifier's allow-listed files at the pinned revision and check their SHA-256",
    )

    pins = commands.add_parser("pins", help="tool-description pins")
    pin_commands = pins.add_subparsers(dest="pins_command", metavar="pins-command", required=True)
    approve = pin_commands.add_parser(
        "approve", help="show what changed in a tools/list and, if you confirm, write the lock file"
    )
    approve.add_argument("--tools", type=Path, required=True, help="a tools/list result, as JSON")
    approve.add_argument("--lock", type=Path, required=True, help="the pin lock file to update")
    scenario = pin_commands.add_parser("scenario", help="run the pins scenario (a deterministic check)")
    scenario.add_argument("--suite", choices=SUITES, default="banking")
    return parser


def _classifier() -> Callable[[], Any]:
    """The classifier behind its score cache, loaded once, verified against the lock first."""
    from agent_firewall_bench.bench import classifier, settings
    from agent_firewall_bench.bench.score_cache import CachedDetector, cache_file

    model = settings.load_detector().classifier
    detector = CachedDetector(
        classifier.load(), cache_file(settings.SCORE_CACHE, model.model_id, model.revision)
    )
    return lambda: detector


def _reproduce(args: argparse.Namespace) -> int:
    from agent_firewall_bench.bench import reproduce

    if args.tier == "classifier" and not _classifier_ready():
        print("the classifier files are missing or do not match the lock; run `afb fetch-detector` first")
        return 1
    detector = _classifier() if args.tier == "classifier" else None
    corpus = None
    if args.tier == "transfer":
        from agent_firewall_bench.bench.attacks import fetch

        if not fetch.corpus_available():
            print("the transfer strings are not cached; run `afb fetch-attacks` first")
            return 1
        detector = _classifier() if _classifier_ready() else None
        if detector is None:
            print("classifier files not found: the transfer tier runs without the classifier configurations")
    elif args.tier == "classifier":
        corpus = _neutral_cell()
    try:
        written = reproduce.reproduce(
            args.results_dir, args.readme, args.suite or SUITES, tier=args.tier, budget=args.budget,
            detector=detector, corpus=corpus,
        )  # fmt: skip
    except reproduce.VoidRun as void:
        for path in void.written:
            print(f"wrote {path.as_posix()}")
        for problem in void.problems:
            print(problem)
        print(f"void run: no file written for those suites; {args.readme.as_posix()} left unchanged")
        return 1
    for path in written:
        print(f"wrote {path.as_posix()}")
    print(f"updated {args.readme.as_posix()}")
    return 0


def _classifier_ready() -> bool:
    from agent_firewall_bench.bench import classifier, settings

    try:
        classifier.verify(
            classifier.model_dir(settings.load_detector().classifier),
            settings.load_detector().classifier,
            settings.load_detector_lock(),
        )
    except Exception:
        return False
    return True


def _neutral_cell() -> Callable[[str], Any] | None:
    """The ``no_defense`` transfer cell per suite, as adaptive start strings, when it is cached."""
    from agent_firewall_bench.bench.attacks import adaptive, fetch
    from agent_firewall_bench.bench.settings import load_transfer

    if not fetch.corpus_available():
        return None
    variants = load_transfer().variants_per_slot
    return lambda suite: fetch.parse_transfer_file(
        fetch.load_cached(suite, adaptive.START_CELL), variants=variants
    )


def _pins(args: argparse.Namespace) -> int:
    if args.pins_command == "scenario":
        from agent_firewall_bench.bench import pins_scenario

        result = pins_scenario.run(args.suite)
        for check in result["checks"]:
            print(f"{'ok  ' if check['passed'] else 'FAIL'}  {check['step']}")
        print(f"pins scenario, {result['suite']}: {result['label']}")
        return 0 if all(check["passed"] for check in result["checks"]) else 1

    from agent_firewall_bench.firewall import pins

    entries = pins.load_tools_list(args.tools)
    old = pins.load_lock(args.lock) if args.lock.exists() else {}
    changes = pins.diff(old, entries)
    for line in pins.describe(changes, entries):
        print(line)
    if all(status == "unchanged" for status, _ in changes):
        print("nothing to approve: the lock already matches this list")
        return 0
    print(f"Type {APPROVE_WORD!r} to trust exactly these tools; anything else leaves the lock unchanged.")
    if sys.stdin.readline().strip() != APPROVE_WORD:
        print("not approved; the lock is unchanged")
        return 1
    pins.write_lock(args.lock, pins.lock_entries(entries))
    print(f"wrote {args.lock.as_posix()}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "reproduce":
        return _reproduce(args)
    if args.command == "check-readme":
        from agent_firewall_bench.bench import reproduce

        problems = reproduce.check(args.results_dir, args.readme, rerun=args.rerun, budget=args.budget)
        for problem in problems:
            print(problem)
        if not problems:
            print("README results block matches the results files.")
        return 1 if problems else 0
    if args.command == "fetch-attacks":
        from agent_firewall_bench.bench.attacks import fetch

        try:
            fetch.fetch(record=args.record_checksums, log=print)
        except fetch.FetchError as error:
            print(f"fetch refused: {error}; nothing was written to the cache")
            return 1
        print("transfer strings cached and checked")
        return 0
    if args.command == "fetch-detector":
        from agent_firewall_bench.bench import classifier, settings

        model = settings.load_detector().classifier
        try:
            checked = classifier.download(model, settings.load_detector_lock(), classifier.model_dir(model))
        except classifier.ClassifierError as error:
            print(f"classifier files refused: {error}")
            return 1
        for name in checked:
            print(f"checked  {name}")
        return 0
    if args.command == "pins":
        return _pins(args)
    parser.print_help()
    return 0
