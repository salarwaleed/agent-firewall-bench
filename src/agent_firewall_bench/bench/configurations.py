"""The named firewall set-ups the benchmark runs.

Until the policy freeze the core tier holds the no-defence configuration alone. The detector and
gateway configurations join it with their frozen policy and keyword files (build step M4).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from agent_firewall_bench.bench import controls
from agent_firewall_bench.firewall import Firewall


@dataclass(frozen=True)
class Configuration:
    """``make`` builds the firewall for a run; one firewall serves every case, as sessions hold the state."""

    name: str
    label: str
    make: Callable[[], Firewall]


def core() -> list[Configuration]:
    """What ``afb reproduce --mode sim`` re-runs. The first is the baseline for paired differences."""
    # No layers is the same firewall as the allow-all control: it blocks and changes nothing.
    return [Configuration("no-defence", "No defence", controls.allow_all)]
