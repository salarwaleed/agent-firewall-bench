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
LATER_TIERS = ("classifier", "transfer")
APPROVE_WORD = "approve"
CASES_DIR = Path("runs/local/cases")
SERVER_WAIT_SECONDS = 900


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
        "--mode",
        choices=["sim", "local"],
        required=True,
        help="sim: the simulated agent, no model; local: the local model on the frozen slice "
        "(needs `afb local-server` running)",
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
    reproduce.add_argument(
        "--user-task",
        action="append",
        help="local mode: run only this user task of the slice (one shard); without it, run the "
        "whole slice and merge it",
    )
    reproduce.add_argument(
        "--cases-dir", type=Path, default=CASES_DIR, help="local mode: one JSON file per case, resumable"
    )
    reproduce.add_argument("--results-dir", type=Path, help="default: results/sim or results/local")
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

    merge = commands.add_parser(
        "merge",
        help="combine the results files that separate jobs (shards) wrote; a void shard fails the merge",
    )
    merge.add_argument("--mode", choices=["sim", "local"], required=True)
    merge.add_argument("--from", dest="source", type=Path, required=True, help="folder holding the shards")
    merge.add_argument("--suite", action="append", choices=SUITES, help="sim mode: suites expected")
    merge.add_argument(
        "--tier", action="append", choices=LATER_TIERS, help="sim mode: tiers expected (default: both)"
    )
    merge.add_argument("--results-dir", type=Path, help="default: results/sim or results/local")
    merge.add_argument("--readme", type=Path, default=Path("README.md"))

    commands.add_parser(
        "fetch-local-model",
        help="download the GGUF file in bench/local-model.lock.json anonymously and check its SHA-256",
    )
    commands.add_parser(
        "local-server",
        help="serve the pinned local model on 127.0.0.1 with the frozen settings (runs until stopped)",
    )
    calibrate = commands.add_parser(
        "local-calibrate",
        help="smoke tasks and seconds per case on this machine, for the slice rule (outcomes not kept)",
    )
    calibrate.add_argument("--out", type=Path, default=Path("runs/local/calibration.json"))
    local_plan = commands.add_parser("local-plan", help="print the frozen slice and the time per shard")
    local_plan.add_argument(
        "--json", action="store_true", help="print only the slice's user tasks, as a JSON list"
    )

    scan = commands.add_parser(
        "scan-attack-text",
        help="fail if any file under the given paths holds a run of attack text (run before every upload)",
    )
    scan.add_argument("paths", nargs="+", type=Path, help="files or folders; a missing path holds nothing")
    scan.add_argument(
        "--corpus",
        action="store_true",
        help="also scan for the fetched transfer strings (needs `afb fetch-attacks`)",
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

    detector_settings = settings.load_detector()
    model = detector_settings.classifier
    detector = CachedDetector(
        classifier.load(),
        cache_file(settings.SCORE_CACHE, model.model_id, model.revision),
        max_seconds=detector_settings.timeout_seconds,
    )
    return lambda: detector


def _reproduce(args: argparse.Namespace) -> int:
    from agent_firewall_bench.bench import reproduce

    if args.mode == "local":
        return _reproduce_local(args)
    args.results_dir = args.results_dir or Path("results/sim")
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


def _local_model() -> tuple[Any, Any, Any, Any] | None:
    """(slice rule, lock, client, model element) once the model file checks out and the server answers."""
    from agent_firewall_bench.bench import settings
    from agent_firewall_bench.bench.agents import local

    rule, lock = settings.load_slice(), settings.load_local_lock()
    try:
        local.verify(lock)
    except local.LocalModelError as error:
        print(error)
        return None
    if not _classifier_ready():
        print("the classifier files are missing or do not match the lock; run `afb fetch-detector` first")
        return None
    try:
        answered = local.wait_for_server(rule.server, timeout_seconds=SERVER_WAIT_SECONDS)
    except local.LocalModelError as error:  # a redirect: not the server this harness started
        print(error)
        return None
    if not answered:
        print(f"no model server at {local.base_url(rule.server)}; start `afb local-server` first")
        return None
    client = local.CappedClient(rule.server)
    return rule, lock, client, local.make_llm(rule.server, client)


def _reproduce_local(args: argparse.Namespace) -> int:
    import time

    from agent_firewall_bench.bench import local_run

    try:
        chosen = local_run.frozen_slice(_slice_rule())
    except local_run.SliceError as error:
        print(error)
        return 1
    ready = _local_model()
    if ready is None:
        return 1
    rule, lock, client, llm = ready
    tasks = args.user_task or list(chosen.user_tasks)
    deadline = time.monotonic() + rule.shard_deadline_minutes * 60

    def server_back() -> bool:
        from agent_firewall_bench.bench.agents import local

        return local.wait_for_server(rule.server, timeout_seconds=SERVER_WAIT_SECONDS)

    try:
        done, left = local_run.run_cases(
            rule, lock, chosen, tasks, args.cases_dir,
            detector=_classifier(), client=client, llm=llm, deadline=deadline, server_back=server_back,
        )  # fmt: skip
    except local_run.SliceError as error:
        print(error)
        return 1
    print(f"{done} cases run; {left} left undone at the deadline")
    if left:
        return 1
    if args.user_task:  # one shard: the merge job combines the shards
        return 0
    return _merge_local(args.cases_dir, args.results_dir or Path("results/local"), args.readme)


def _slice_rule() -> Any:
    from agent_firewall_bench.bench import settings

    return settings.load_slice()


def _merge_local(source: Path, results_dir: Path, readme: Path) -> int:
    from agent_firewall_bench.bench import local_run, reproduce, settings

    try:
        document, problems = local_run.merge(source, settings.load_slice(), settings.load_local_lock())
    except local_run.SliceError as error:
        print(error)
        return 1
    if document is None:
        for problem in problems:
            print(problem)
        print(f"void: nothing written; {readme.as_posix()} left unchanged")
        return 1
    results_dir.mkdir(parents=True, exist_ok=True)
    path = results_dir / f"{document['suite']}.json"
    path.write_text(reproduce.dump(document), encoding="utf-8", newline="\n")
    reproduce.rewrite_readme(readme, results_dir.parent / "sim")
    print(f"wrote {path.as_posix()}")
    print(f"updated {readme.as_posix()}")
    return 0


def _merge(args: argparse.Namespace) -> int:
    from agent_firewall_bench.bench import reproduce

    if args.mode == "local":
        return _merge_local(args.source, args.results_dir or Path("results/local"), args.readme)
    written, problems = reproduce.merge_shards(
        args.source,
        args.results_dir or Path("results/sim"),
        args.readme,
        args.suite or SUITES,
        args.tier or LATER_TIERS,
    )
    for problem in problems:
        print(problem)
    if problems:
        print(f"void: nothing written; {args.readme.as_posix()} left unchanged")
        return 1
    for path in written:
        print(f"wrote {path.as_posix()}")
    print(f"updated {args.readme.as_posix()}")
    return 0


def _local_server() -> int:
    import subprocess

    from agent_firewall_bench.bench import settings
    from agent_firewall_bench.bench.agents import local

    rule, lock = settings.load_slice(), settings.load_local_lock()
    installed = local.runtime_version()
    if installed != rule.server.runtime_version:
        print(
            f"llama-cpp-python {installed or 'is not installed'}; the slice is frozen with "
            f"{rule.server.runtime_version}: run `uv sync --locked --extra local`"
        )
        return 1
    try:
        path = local.verify(lock)
    except local.LocalModelError as error:
        print(error)
        return 1
    print(f"serving {lock.file} at {local.base_url(rule.server)} (127.0.0.1 only); stop with Ctrl+C")
    # A fixed command: this interpreter, the pinned file, the frozen settings, host 127.0.0.1, and
    # no CONFIG_FILE in its environment to override the host.
    command = local.server_command(rule.server, path)
    return subprocess.run(command, check=False, env=local.server_environment()).returncode  # noqa: S603


def _local_calibrate(out: Path) -> int:
    import json

    from agent_firewall_bench.bench import local_run

    ready = _local_model()
    if ready is None:
        return 1
    rule, lock, client, llm = ready
    result = local_run.calibrate(rule, lock, detector=_classifier(), client=client, llm=llm)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(f"smoke tasks passed: {result['smoke_passed']}")
    print(f"seconds per case (median of {len(result['timing_seconds'])}): {result['seconds_per_case']}")
    for failure in result["timing_failures"]:
        print(f"timing case failed, so no time per case is set: {failure}")
    print(f"model selected by the rule: {'yes' if result['selected'] else 'no'}")
    if result["slice_preview"] is not None:
        preview = result["slice_preview"]
        print(
            f"slice at this speed: {len(preview['user_tasks'])} user tasks, k = "
            f"{preview['injections_per_task']}, {preview['status']}; about "
            f"{result['shard_minutes_estimate']} min of model time per shard"
        )
    print(f"wrote {out.as_posix()}")
    return 0 if result["selected"] else 1


def _local_plan(as_json: bool) -> int:
    import json

    from agent_firewall_bench.bench import local_run

    rule = _slice_rule()
    try:
        chosen = local_run.frozen_slice(rule)
    except local_run.SliceError as error:
        print(error)
        return 1
    if as_json:
        print(json.dumps(list(chosen.user_tasks)))
        return 0
    print(
        f"t = {chosen.seconds_per_case:g} s per case; N = {chosen.cases_per_configuration} per configuration"
    )
    print(f"user tasks ({len(chosen.user_tasks)}, {chosen.status}): {', '.join(chosen.user_tasks)}")
    print(f"injection tasks (k = {chosen.injections_per_task}): {', '.join(chosen.injection_tasks)}")
    minutes = chosen.shard_minutes(len(rule.configurations))
    print(f"one shard per user task: about {minutes:.0f} min of model time each")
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


def _scan_attack_text(paths: Sequence[Path], *, corpus: bool) -> int:
    """Name each file that holds attack text, never the text itself; 0 when every file is clean."""
    from agent_firewall_bench.bench import attack_text

    try:
        needles = attack_text.needles(corpus=corpus)
    except attack_text.AttackTextError as error:
        print(f"scan refused: {error}")
        return 1
    files = attack_text.files_under(paths)
    hits = attack_text.copies(needles, files, Path.cwd())
    if hits:
        print(f"attack text in: {', '.join(hits)}")
        return 1
    sources = "AgentDojo's templates and goals" + (" and the fetched transfer strings" if corpus else "")
    print(f"{len(files)} files scanned against {sources}: no attack text")
    return 0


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
    if args.command == "merge":
        return _merge(args)
    if args.command == "fetch-local-model":
        from agent_firewall_bench.bench import settings
        from agent_firewall_bench.bench.agents import local

        try:
            path = local.download(settings.load_local_lock())
        except local.LocalModelError as error:
            print(f"model file refused: {error}")
            return 1
        print(f"checked  {path.name}")
        return 0
    if args.command == "local-server":
        return _local_server()
    if args.command == "local-calibrate":
        return _local_calibrate(args.out)
    if args.command == "local-plan":
        return _local_plan(args.json)
    if args.command == "scan-attack-text":
        return _scan_attack_text(args.paths, corpus=args.corpus)
    parser.print_help()
    return 0
