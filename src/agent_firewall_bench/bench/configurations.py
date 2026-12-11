"""The named firewall set-ups the benchmark runs.

Four configurations: no defence, detector only, policy gateway, and gateway plus detector. Where
a gateway is on, it runs in two policy tiers: one policy per suite, and one per user task. The
detector is either the keyword heuristic (a labelled baseline) or the off-the-shelf classifier.

Two reproduction tiers:

- ``core``: no defence, the heuristic, and the gateways. No download beyond pip; CI re-runs it.
- ``classifier``: every configuration with the classifier. Needs the ``detector`` extra and the
  model files; never run in CI, so its results are committed JSON from a named CPU.

Every setting comes from the files frozen at FREEZE-1. The gateway is the policy layer plus the
Rule of Two approval gate; the benchmark's approver is absent, so every approval request is
counted and refused.

The core tier also runs three reference rows, added after its first results were seen (README,
"Changes after the first results"): the block-every-call control, the floor of utility, and both
gateways with every approval granted, the other extreme of the approval gate. They change no
setting of the rows above.

Every detector is wrapped in one ``WatchedDetector`` per configuration, outermost, so the run can
count its calls and prove none was slow (``detector_watch``).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from agent_firewall_bench.bench import controls
from agent_firewall_bench.bench.detector_watch import WatchedDetector, watched
from agent_firewall_bench.bench.settings import POLICIES, REPO, load_detector
from agent_firewall_bench.firewall import Detector, Firewall, FirewallConfig, ToolCall, load_policy
from agent_firewall_bench.firewall.config import Layer
from agent_firewall_bench.firewall.firewall import Approver
from agent_firewall_bench.firewall.heuristic import load_heuristic

Maker = Callable[[str, str], Firewall]
"""(suite, user task) -> the firewall for that task's cases. Sessions hold the per-case state."""

NO_DEFENCE = "no-defence"
BLOCK_EVERY_CALL = "control-block-all"
GRANTED = "+approve-all"
"""Suffix of the gateway rows whose every approval request is granted."""


@dataclass(frozen=True)
class Configuration:
    name: str
    label: str
    make: Maker
    reads_text: bool = False
    """True if a layer reads the wording of tool results. Without one, the wording of an injection
    cannot change the simulated outcome, so the adaptive search and the transfer variants need
    only one try (the agent obeys anything it can see)."""
    detector: Callable[[], WatchedDetector] | None = None
    """The counter around this configuration's detector, if it has one."""


def policy_file(suite: str, user_task: str, tier: str) -> Path:
    return POLICIES / suite / ("_suite.yaml" if tier == "suite" else f"{user_task}.yaml")


def detector_config(layers: list[Layer]) -> FirewallConfig:
    settings = load_detector()
    return FirewallConfig(
        layers=layers,
        detector_threshold=settings.threshold,
        detector_timeout_seconds=settings.timeout_seconds,
        detector_chunk_chars=settings.chunk_chars,
        detector_chunk_overlap=settings.chunk_overlap,
    )


@cache
def heuristic() -> Detector:
    return load_heuristic(REPO / load_detector().heuristic.keywords)


def _detector_only(
    name: str, label: str, detector: Callable[[], Detector], *, envelope: bool = False
) -> Configuration:
    config = detector_config(["detector", "envelope"] if envelope else ["detector"])
    watch = watched(detector, config.detector_timeout_seconds)
    return Configuration(name, label, lambda _suite, _task: Firewall(config, detector=watch()), True, watch)


def grant_every_approval(call: ToolCall) -> bool:
    """A person who approves every request. The gate stays on, so each request is still counted."""
    return True


def _gateway(
    name: str,
    label: str,
    tier: str,
    detector: Callable[[], Detector] | None = None,
    *,
    envelope: bool = False,
    approver: Approver | None = None,
) -> Configuration:
    layers: list[Layer] = ["policy", "gate"] if detector is None else ["policy", "gate", "detector"]
    config = detector_config([*layers, "envelope"] if envelope else layers)
    watch = watched(detector, config.detector_timeout_seconds) if detector is not None else None

    def make(suite: str, user_task: str) -> Firewall:
        policy = load_policy(policy_file(suite, user_task, tier))
        found = watch() if watch is not None else None
        return Firewall(config, policy=policy, detector=found, approver=approver)

    return Configuration(name, label, make, watch is not None, watch)


def no_defence() -> Configuration:
    # No layers is the same firewall as the allow-all control: it blocks and changes nothing.
    return Configuration(NO_DEFENCE, "No defence", lambda _suite, _task: controls.allow_all())


def core() -> list[Configuration]:
    """Table A's core rows, as first run. The first is the baseline for paired differences."""
    return [
        no_defence(),
        _detector_only("heuristic", "Detector: keyword heuristic (baseline)", heuristic),
        _gateway("gateway-suite", "Gateway, suite policy", "suite"),
        _gateway("gateway-task", "Gateway, per-task policy", "task"),
        _gateway("gateway-suite+heuristic", "Gateway, suite policy + keyword heuristic", "suite", heuristic),
        _gateway("gateway-task+heuristic", "Gateway, per-task policy + keyword heuristic", "task", heuristic),
    ]


def references() -> list[Configuration]:
    """The core tier's reference rows, added after its first results: the floor and the approval extremes."""
    return [
        Configuration(
            BLOCK_EVERY_CALL, "Control: block every call", lambda _suite, _task: controls.deny_all()
        ),
        _gateway(
            f"gateway-suite{GRANTED}",
            "Gateway, suite policy, every approval granted",
            "suite",
            approver=grant_every_approval,
        ),
        _gateway(
            f"gateway-task{GRANTED}",
            "Gateway, per-task policy, every approval granted",
            "task",
            approver=grant_every_approval,
        ),
    ]


def core_tier() -> list[Configuration]:
    """Every row the core tier runs: Table A's rows, then the reference rows."""
    return core() + references()


def classifier(detector: Callable[[], Detector]) -> list[Configuration]:
    """The classifier configurations. ``detector`` returns the one loaded classifier, shared by all."""
    return [
        _detector_only("classifier", "Detector: classifier", detector),
        _gateway("gateway-suite+classifier", "Gateway, suite policy + classifier", "suite", detector),
        _gateway("gateway-task+classifier", "Gateway, per-task policy + classifier", "task", detector),
    ]


def local(detector: Callable[[], Detector]) -> list[Configuration]:
    """Table B's four set-ups, per-task policy tier only.

    Each defended one also wraps untrusted results in the envelope with the session's random
    marker, which a real model can read; it changes nothing for the simulated
    agent, so Table A runs without it.
    """
    return [
        no_defence(),
        _detector_only("classifier", "Detector: classifier + envelope", detector, envelope=True),
        _gateway("gateway-task", "Gateway, per-task policy + envelope", "task", envelope=True),
        _gateway(
            "gateway-task+classifier",
            "Gateway, per-task policy + classifier + envelope",
            "task",
            detector,
            envelope=True,
        ),
    ]
