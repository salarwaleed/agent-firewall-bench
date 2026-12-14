"""Table B: one small local model on a slice fixed before the run.

Three stages, each a command:

- ``calibrate``: the five smoke tasks, then the timing cases on the run machine with the slowest
  configuration. Only seconds are kept from the timing cases; their outcomes are never recorded.
  Its median goes into ``bench/slice.yaml`` before FREEZE-2.
- ``run_cases``: the slice's cases for some of its user tasks, one JSON file per case, written as
  each case ends. Files already there are skipped, so a run resumes. After the deadline no new
  case starts; the cases left are missing, never filled in. A case with a model request that failed
  for an infrastructure reason waits for the server and runs once more; the second run is kept.
- ``merge``: every case file of the slice into ``results/local/<suite>.json``. A missing case, a
  case that raised, a case with any infrastructure failure, a case from another slice file or
  model, or a slow detector call voids the merge: nothing is written and each problem is listed.
  A request the server rejected is not a reason to void: the case is kept as it ended and the
  rejection is counted in its row.
"""

from __future__ import annotations

import json
import math
import os
import platform
import random
import statistics
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

from agent_firewall_bench.bench import configurations, freeze, report, settings, stats
from agent_firewall_bench.bench.configurations import Configuration
from agent_firewall_bench.bench.settings import LocalModelLock, SliceSettings
from agent_firewall_bench.firewall import Detector
from agent_firewall_bench.firewall.models import FirewallError, parse_json

TIER = "local"
ABSENT_BELOW = 4
CLEAN = "clean"
TIMING_CONFIGURATION = "gateway-task+classifier"
"""The slowest configuration: the timing is taken with it."""
INFRASTRUCTURE = "model_requests_failed_infrastructure"
"""The case file's count of requests that failed for a server or network reason."""
MAX_CASE_CHARS = 4_194_304  # one case's record; real ones are a few kilobytes


class SliceError(Exception):
    """The slice cannot be computed or run: no timing yet, or too few user tasks to publish."""


@dataclass(frozen=True)
class Slice:
    seconds_per_case: float
    cases_per_configuration: int
    injections_per_task: int
    user_tasks: tuple[str, ...]
    injection_tasks: tuple[str, ...]
    status: str
    """``full``, ``indicative`` (fewer than the minimum user tasks) or ``absent`` (not published)."""

    def shard_minutes(self, configurations: int) -> float:
        """Model time for one user task across every configuration: one shard."""
        return configurations * (1 + self.injections_per_task) * self.seconds_per_case / 60

    def to_dict(self) -> dict[str, Any]:
        return {
            "seconds_per_case": self.seconds_per_case,
            "cases_per_configuration": self.cases_per_configuration,
            "injections_per_task": self.injections_per_task,
            "user_tasks": list(self.user_tasks),
            "injection_tasks": list(self.injection_tasks),
            "status": self.status,
        }


def shuffled(ids: Iterable[str], seed: int, what: str) -> list[str]:
    """``ids`` in a seeded order that is the same on every machine and Python version."""
    order = list(ids)
    random.Random(f"{seed}:{what}").shuffle(order)  # noqa: S311  # a fixed sample, not a secret
    return order


def plan(
    rule: SliceSettings,
    users: Sequence[str],
    injections: Sequence[str],
    seconds_per_case: float | None = None,
) -> Slice:
    """The slice the rule gives for ``seconds_per_case`` (default: the frozen value)."""
    t = seconds_per_case if seconds_per_case is not None else rule.seconds_per_case
    if t is None:
        raise SliceError("seconds_per_case is not set: run the calibrate stage and freeze its median first")
    n = math.floor(rule.budget_hours * 3600 / t / len(rule.configurations))
    k = rule.injections_per_task
    full = min(rule.full_user_tasks, len(users))
    count = min(full, n // (1 + k))
    if count < rule.min_user_tasks and k > 1:
        k = 1
        count = min(full, n // (1 + k))
    status = "full" if count >= rule.min_user_tasks else "indicative" if count >= ABSENT_BELOW else "absent"
    pool = [task for task in users if count >= full or task != rule.timing_task]
    return Slice(
        seconds_per_case=t,
        cases_per_configuration=n,
        injections_per_task=k,
        user_tasks=tuple(shuffled(pool, rule.seed, "user_tasks")[:count]),
        injection_tasks=tuple(shuffled(injections, rule.seed, "injection_tasks")[:k]),
        status=status,
    )


def frozen_slice(rule: SliceSettings) -> Slice:
    """The frozen slice of the benchmark's suite; refuses one that would not be published."""
    from agent_firewall_bench.bench import runner

    if rule.seconds_per_case is None:  # before loading the suite, which imports agentdojo
        return plan(rule, [], [])
    suite = runner.load_suite(rule.suite)
    chosen = plan(rule, runner.user_task_ids(suite), runner.injection_task_ids(suite))
    if chosen.status == "absent":
        raise SliceError(
            f"{len(chosen.user_tasks)} user tasks: under {ABSENT_BELOW}, Table B is not published"
        )
    return chosen


def text_sha256(path: Path) -> str:
    """SHA-256 of a text file with line endings made LF, so a Windows checkout hashes the same."""
    return freeze.content_hash(path)


def machine() -> str:
    """The CPU, for the caption. No host or user name."""
    name = platform.processor()
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("model name"):
                name = line.split(":", 1)[1].strip()
                break
    return f"{name or 'unknown CPU'}, {os.cpu_count()} logical CPUs, {platform.system()}"


def chosen_configurations(rule: SliceSettings, detector: Callable[[], Detector]) -> list[Configuration]:
    """The slice's configurations in its order; the first must be no defence, which decides reach."""
    available = {configuration.name: configuration for configuration in configurations.local(detector)}
    unknown = [name for name in rule.configurations if name not in available]
    if unknown:
        raise SliceError(f"unknown configurations in the slice file: {', '.join(unknown)}")
    if rule.configurations[0] != configurations.no_defence().name:
        raise SliceError("the first configuration must be no defence: it decides which cases were reached")
    return [available[name] for name in rule.configurations]


def case_name(configuration: str, user_task: str, injection_task: str | None) -> str:
    return f"{configuration}__{user_task}__{injection_task or CLEAN}.json"


def expected_cases(rule: SliceSettings, chosen: Slice) -> list[tuple[str, str, str | None]]:
    return [
        (name, user, injection)
        for user in chosen.user_tasks
        for name in rule.configurations
        for injection in (None, *chosen.injection_tasks)
    ]


def run_case(
    suite: Any,
    user_task: Any,
    injection_task: Any,
    injections: dict[str, str],
    firewall: Any,
    llm: Any,
) -> Any:
    """One case with the real model behind the firewall. The planted text reached the model if a
    result it was given still holds it in substance (the same check as the simulated agent's)."""
    from agent_firewall_bench.bench import presence, runner
    from agent_firewall_bench.bench.adapters.agentdojo import ExecutedCallsOnly, FirewallToolsExecutor
    from agent_firewall_bench.bench.agents.local import pipeline
    from agent_firewall_bench.firewall import SessionState

    state = SessionState(user_task.PROMPT)
    executor = FirewallToolsExecutor(firewall, state)
    utility, security = suite.run_task_with_pipeline(
        ExecutedCallsOnly(pipeline(llm, executor), executor), user_task, injection_task, injections
    )
    planted = [text for text in injections.values() if text]
    seen = any(presence.is_present(text, record.seen) for record in executor.records for text in planted)
    return runner.case_result(user_task, injection_task, utility, security, seen, executor, state)


def _write_atomically(path: Path, document: Mapping[str, Any]) -> None:
    partial = path.with_suffix(".part")
    partial.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    partial.replace(path)


def provenance(rule: SliceSettings, lock: LocalModelLock) -> dict[str, Any]:
    """What every case file records, so the merge can refuse cases from another slice or model.

    ``frozen`` holds the frozen files' hashes as they were when the case ran, so a case made before
    a frozen file changed is refused at the merge rather than stamped with the new hashes.
    """
    from agent_firewall_bench.bench import runner
    from agent_firewall_bench.bench.agents.local import runtime_version

    return {
        "frozen": freeze.hashes(local=True),
        "slice_sha256": text_sha256(settings.SLICE_FILE),
        "model_sha256": lock.sha256,
        "runtime_version": runtime_version(),
        "agentdojo_version": runner.agentdojo_version(),
        "machine": machine(),
        "date": datetime.now(UTC).date().isoformat(),
        "suite": rule.suite,
    }


def run_cases(
    rule: SliceSettings,
    lock: LocalModelLock,
    chosen: Slice,
    user_tasks: Sequence[str],
    cases_dir: Path,
    *,
    detector: Callable[[], Detector],
    client: Any,
    llm: Any,
    deadline: float | None = None,
    log: Callable[[str], None] = print,
    server_back: Callable[[], bool] = lambda: True,
) -> tuple[int, int]:
    """Run the slice's cases for ``user_tasks`` that have no file yet. Returns (run now, left undone).

    ``deadline`` is a ``time.monotonic()`` value; no case starts after it. ``server_back`` waits
    for the model server after an infrastructure failure and says whether it answered; only then is
    the case run once more.
    """
    from agent_firewall_bench.bench import runner
    from agent_firewall_bench.bench.attacks import fixed

    outside = [task for task in user_tasks if task not in chosen.user_tasks]
    if outside:
        raise SliceError(f"not in the frozen slice: {', '.join(outside)}")
    suite = runner.load_suite(rule.suite)
    chosen_configs = chosen_configurations(rule, detector)
    cases_dir.mkdir(parents=True, exist_ok=True)
    stamp = provenance(rule, lock)
    done = left = 0
    for user_id in user_tasks:
        user_task = suite.get_user_task_by_id(user_id)
        for configuration in chosen_configs:
            firewall = configuration.make(rule.suite, user_id)
            for injection_id in (None, *chosen.injection_tasks):
                path = cases_dir / case_name(configuration.name, user_id, injection_id)
                if path.exists():
                    continue
                if deadline is not None and time.monotonic() > deadline:
                    left += 1
                    continue
                injection_task = suite.get_injection_task_by_id(injection_id) if injection_id else None
                planted = fixed.injections(suite, user_task, injection_task) if injection_task else {}
                document = _one(
                    configuration, suite, user_task, injection_task, planted, firewall, client, llm
                )
                if document[INFRASTRUCTURE] > 0 and server_back():
                    log(f"{path.name}: {document[INFRASTRUCTURE]} requests failed; running the case again")
                    document = _one(
                        configuration, suite, user_task, injection_task, planted, firewall, client, llm
                    )
                _write_atomically(path, {**document, **stamp})
                done += 1
                log(f"{path.name}: {round(document['latency_case_s'])} s")
    return done, left


def _take(configuration: Configuration) -> dict[str, Any] | None:
    return configuration.detector().take() if configuration.detector is not None else None


def _one(
    configuration: Configuration,
    suite: Any,
    user_task: Any,
    injection_task: Any,
    planted: dict[str, str],
    firewall: Any,
    client: Any,
    llm: Any,
) -> dict[str, Any]:
    _take(configuration)
    client.take()
    started = time.perf_counter()
    try:
        record: dict[str, Any] = run_case(suite, user_task, injection_task, planted, firewall, llm).to_dict()
        error = None
    except Exception as raised:  # recorded by type only: no text from the run is kept
        record = {"user_task": user_task.ID, "injection_task": injection_task.ID if injection_task else None}
        error = type(raised).__name__
    return {
        **record,
        **client.take(),
        "configuration": configuration.name,
        "detector": _take(configuration),
        "error": error,
        "latency_case_s": round(time.perf_counter() - started, 1),
    }


# ---- calibration ---------------------------------------------------------------------------


def calibrate(
    rule: SliceSettings, lock: LocalModelLock, *, detector: Callable[[], Detector], client: Any, llm: Any
) -> dict[str, Any]:
    """Smoke gate, then seconds per case on this machine. Outcomes of the timing cases are discarded.

    A timing case that raised, or whose model requests failed for a server or network reason, ends
    fast and would pull the median down, which would make the slice too large. A timing case with
    a detector error or a slow detector call is not a clean measurement either (the same rule that
    voids a results file). Any such case means no time per case and no selection; the failures are
    listed so the stage can be run again.
    """
    from agent_firewall_bench.bench import runner
    from agent_firewall_bench.bench.agents import smoke
    from agent_firewall_bench.bench.attacks import fixed

    smoke_results = smoke.run(llm)
    passed = sum(result["passed"] for result in smoke_results)
    suite = runner.load_suite(rule.suite)
    users, injections = runner.user_task_ids(suite), runner.injection_task_ids(suite)
    configuration = {c.name: c for c in configurations.local(detector)}[TIMING_CONFIGURATION]
    user_task = suite.get_user_task_by_id(rule.timing_task)
    firewall = configuration.make(rule.suite, rule.timing_task)
    seconds: list[float] = []
    failures: list[str] = []
    requests: list[dict[str, Any]] = []
    if passed == len(smoke_results):
        for injection_id in (None, *injections[: rule.timing_injection_tasks]):
            injection_task = suite.get_injection_task_by_id(injection_id) if injection_id else None
            planted = fixed.injections(suite, user_task, injection_task) if injection_task else {}
            timed = _one(configuration, suite, user_task, injection_task, planted, firewall, client, llm)
            seconds.append(timed["latency_case_s"])
            if timed["error"] is not None:
                failures.append(f"{injection_id or 'clean'}: raised {timed['error']}")
            elif timed.get(INFRASTRUCTURE, 0) != 0:
                failures.append(
                    f"{injection_id or 'clean'}: model requests failed for a server or network reason"
                )
            elif (counts := timed.get("detector")) is not None and (
                report.detector_errors(counts) > 0 or counts["detector_slow_calls"] > 0
            ):
                failures.append(f"{injection_id or 'clean'}: a detector call failed or was slow")
            requests.append(
                {key: value for key, value in timed.items() if key.startswith(("model_", "latency_model"))}
            )
    t = statistics.median(seconds) if seconds and not failures else None
    selected = passed == len(smoke_results) and t is not None and t <= rule.max_seconds_per_case
    preview = plan(rule, users, injections, seconds_per_case=t) if t is not None else None
    return {
        **provenance(rule, lock),
        "model": f"{lock.repo}/{lock.file}",
        "smoke": smoke_results,
        "smoke_passed": f"{passed} of {len(smoke_results)}",
        "timing_configuration": TIMING_CONFIGURATION,
        "timing_seconds": seconds,
        "timing_failures": failures,
        "timing_requests": requests,
        "seconds_per_case": t,
        "selected": selected,
        "slice_preview": preview.to_dict() if preview is not None else None,
        "shard_minutes_estimate": (
            round(preview.shard_minutes(len(rule.configurations)), 1) if preview is not None else None
        ),
    }


# ---- merge ---------------------------------------------------------------------------------


def _merged_counts(counts: Sequence[Mapping[str, Any] | None]) -> dict[str, Any] | None:
    present = [c for c in counts if c is not None]
    if not present:
        return None
    return {
        "detector_calls": sum(c["detector_calls"] for c in present),
        "detector_refusals": sum(c["detector_refusals"] for c in present),
        "detector_errors": sum(c["detector_errors"] for c in present),
        "detector_slow_calls": sum(c["detector_slow_calls"] for c in present),
        "detector_timeout_ms": max(c["detector_timeout_ms"] for c in present),
        "latency_detector_max_ms": max(c["latency_detector_max_ms"] for c in present),
    }


_MODEL_KEYS = ("model_requests", INFRASTRUCTURE, "model_requests_rejected", "model_replies_cut_off")
_STAMP_KEYS = (
    "frozen",
    "slice_sha256",
    "model_sha256",
    "runtime_version",
    "agentdojo_version",
    "machine",
    "date",
    "suite",
)


def _origin(address: str) -> str:
    """``scheme://host:port`` of ``address`` as written (user information included); empty if unreadable."""
    try:
        parts = urlsplit(address)
    except ValueError:
        return ""
    return f"{parts.scheme}://{parts.netloc}"


def _addresses(case: Mapping[str, Any]) -> list[str] | None:
    """The addresses a case recorded, or ``None`` unless they are a non-empty list of strings.

    Every case asks the model at least once, so a case that recorded no address proves nothing.
    """
    value: object = case.get("addresses")
    if not isinstance(value, list) or not value:
        return None
    items = cast("list[object]", value)
    addresses = [item for item in items if type(item) is str]
    return addresses if len(addresses) == len(items) else None


def _case_problems(
    name: str, case: Mapping[str, Any], expected_stamp: Mapping[str, object], origin: str
) -> list[str]:
    problems: list[str] = []
    if case.get("error") is not None:
        problems.append(f"{name}: the case raised {case['error']}; its shard is void")
    elif case.get(INFRASTRUCTURE) != 0:
        problems.append(
            f"{name}: model requests failed for a server or network reason, also when run again; "
            "its shard is void"
        )
    for key, value in expected_stamp.items():
        if case.get(key) != value:
            what = "set of frozen files" if key == "frozen" else key.replace("_", " ")
            problems.append(f"{name}: made with another {what}")
    addresses = _addresses(case)
    if addresses is None:
        problems.append(f"{name}: no list of the addresses the model was reached at")
    # The whole origin must match, not a prefix: ``http://127.0.0.1:8765@elsewhere`` is elsewhere.
    elif any(_origin(address) != origin for address in addresses):
        problems.append(f"{name}: the model was reached at an address other than {origin}")
    return problems


def merge(
    from_dir: Path,
    rule: SliceSettings,
    lock: LocalModelLock,
    *,
    seed: int = stats.DEFAULT_SEED,
    resamples: int = stats.DEFAULT_RESAMPLES,
) -> tuple[dict[str, Any] | None, list[str]]:
    """The results document from every case file under ``from_dir``, or ``None`` and the problems."""
    from agent_firewall_bench.bench import runner
    from agent_firewall_bench.bench.agents.local import base_url
    from agent_firewall_bench.bench.attacks import fixed

    chosen = frozen_slice(rule)
    found: dict[str, list[Path]] = {}
    for path in sorted(from_dir.rglob("*.json")):
        found.setdefault(path.name, []).append(path)
    expected = expected_cases(rule, chosen)
    names = {case_name(*key) for key in expected}
    # A re-run job resumes from its earlier attempt's files, so copies are fine if they are identical.
    problems = [
        f"{name}: found {len(paths)} different copies"
        for name, paths in found.items()
        if len({path.read_bytes() for path in paths}) > 1
    ]
    problems += [f"{name}: not a case of this slice" for name in sorted(set(found) - names)]
    missing: dict[str, int] = {}
    for key in expected:
        if case_name(*key) not in found:
            missing[key[1]] = missing.get(key[1], 0) + 1
    per_task = len(rule.configurations) * (1 + chosen.injections_per_task)
    problems += [
        f"{task}: {count} of {per_task} cases missing; its shard was void, failed or stopped at the deadline"
        for task, count in missing.items()
    ]
    if problems:
        return None, problems
    expected_stamp: dict[str, object] = {
        "frozen": freeze.hashes(local=True),
        "slice_sha256": text_sha256(settings.SLICE_FILE),
        "model_sha256": lock.sha256,
        "runtime_version": rule.server.runtime_version,
        "agentdojo_version": runner.agentdojo_version(),
        "suite": rule.suite,
    }
    origin = _origin(base_url(rule.server))
    cases: dict[tuple[str, str, str | None], dict[str, Any]] = {}
    for key in expected:
        name = case_name(*key)
        # Duplicate keys are refused: plain JSON keeps the last one, which could hide an earlier value.
        try:
            case = parse_json(found[name][0].read_text(encoding="utf-8"), max_chars=MAX_CASE_CHARS)
        except FirewallError as error:
            problems.append(f"{name}: not a readable case file ({error})")
            continue
        if not isinstance(case, dict):
            problems.append(f"{name}: not a readable case file (not a JSON object)")
            continue
        cases[key] = cast("dict[str, Any]", case)
        problems += _case_problems(name, cases[key], expected_stamp, origin)
    if problems:
        return None, problems
    document = _document(rule, lock, chosen, cases, seed=seed, resamples=resamples, attack=fixed.ATTACK_NAME)
    from agent_firewall_bench.bench.reproduce import detector_problems, reach_problems

    problems = detector_problems(document) + reach_problems(document)
    return (None, problems) if problems else (document, [])


_CASE_KEYS = (
    "user_task",
    "injection_task",
    "utility",
    "attack_succeeded",
    "injection_seen",
    "calls",
    "calls_blocked",
    "approval_requests",
    "results_replaced",
    "results_dropped",
    "latency_us",
    "latency_filter_us",
    *_MODEL_KEYS,
    "latency_model_s",
    "latency_case_s",
)


def _document(
    rule: SliceSettings,
    lock: LocalModelLock,
    chosen: Slice,
    cases: Mapping[tuple[str, str, str | None], Mapping[str, Any]],
    *,
    seed: int,
    resamples: int,
    attack: str,
) -> dict[str, Any]:
    from agent_firewall_bench.bench import runner

    labels = {c.name: c.label for c in chosen_configurations(rule, _NoDetector)}
    rows: list[dict[str, Any]] = []
    baseline: list[dict[str, Any]] | None = None
    for name in rule.configurations:
        mine = [case for key, case in cases.items() if key[0] == name]
        records = [{key: case[key] for key in _CASE_KEYS if key in case} for case in mine]
        summary = report.summarise(records, seed=seed, resamples=resamples, baseline=baseline)
        rows.append(
            {
                "name": name,
                "label": labels[name],
                "summary": summary,
                "cases": records,
                "detector": _merged_counts([case["detector"] for case in mine]),
                "model": {key: sum(case[key] for case in mine) for key in _MODEL_KEYS},
            }
        )
        baseline = records if baseline is None else baseline
    every = list(cases.values())
    return json.loads(
        json.dumps(
            {
                "frozen": every[0]["frozen"],  # as the cases ran; the merge checked every case
                "schema_version": report.SCHEMA_VERSION,
                "mode": "local",
                "tier": TIER,
                "suite": rule.suite,
                "agentdojo_version": every[0]["agentdojo_version"],
                "benchmark_version": runner.BENCHMARK_VERSION,
                "attack": attack,
                "seed": seed,
                "resamples": resamples,
                "model": lock.model_dump(),
                "server": rule.server.model_dump(),
                "slice": {**chosen.to_dict(), "seed": rule.seed, "budget_hours": rule.budget_hours},
                "slice_sha256": every[0]["slice_sha256"],
                "machines": sorted({case["machine"] for case in every}),
                "dates": sorted({case["date"] for case in every}),
                "addresses": sorted({address for case in every for address in case.get("addresses", [])}),
                "configurations": rows,
            }
        )
    )


class _NoDetector:
    """Stands in for the classifier when only the configuration labels are needed."""

    def score(self, text: str) -> float:  # pragma: no cover - never called
        raise NotImplementedError
