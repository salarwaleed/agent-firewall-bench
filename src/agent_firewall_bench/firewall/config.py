"""Configuration that fails closed (REQ 8).

Every model is strict (no type coercion) and forbids unknown keys, so a typo raises instead of
quietly switching a layer off. YAML goes through ``safe_load`` semantics with a size cap, and
duplicate keys and aliases are refused.
"""

from __future__ import annotations

import math
from collections.abc import Hashable, Iterable
from pathlib import Path
from typing import Any, Literal, cast

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from agent_firewall_bench.firewall.detector import MIN_CHUNK_OVERLAP
from agent_firewall_bench.firewall.models import FirewallError

MAX_YAML_BYTES = 65_536

Layer = Literal["policy", "gate", "pins", "detector", "envelope"]


class ConfigError(FirewallError):
    """A configuration, policy or lock file that cannot be trusted. The firewall then blocks everything."""


class StrictModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)


class FirewallConfig(StrictModel):
    """Which layers run. No layers is the no-defence configuration.

    ``policy``: allow-list per tool and argument. ``gate``: Rule of Two approval in a tainted
    session. ``pins``: tool descriptions must match the lock file. ``detector``: scan results
    and replace flagged ones. ``envelope``: wrap untrusted results in a marked envelope.
    """

    layers: list[Layer] = Field(default_factory=list[Layer])
    detector_threshold: float = 0.5
    detector_timeout_seconds: float = Field(default=2.0, gt=0, le=2.0)
    # Characters per scanned chunk and the overlap between neighbours (REQ 7). The frozen
    # detector config sets them for the classifier; the defaults stay well inside its 512 tokens.
    detector_chunk_chars: int = Field(default=1_000, ge=2 * MIN_CHUNK_OVERLAP, le=100_000)
    detector_chunk_overlap: int = Field(default=200, ge=MIN_CHUNK_OVERLAP)

    @field_validator("layers")
    @classmethod
    def _no_repeats(cls, layers: list[Layer]) -> list[Layer]:
        if len(set(layers)) != len(layers):
            raise ValueError("a layer is listed twice")
        return layers

    @model_validator(mode="after")
    def _overlap_below_chunk(self) -> FirewallConfig:
        if self.detector_chunk_overlap >= self.detector_chunk_chars:
            raise ValueError("chunk overlap must be less than the chunk size")
        return self

    @field_validator("detector_threshold")
    @classmethod
    def _threshold_in_range(cls, threshold: float) -> float:
        if not (math.isfinite(threshold) and 0 < threshold <= 1):
            raise ValueError("threshold must be in (0, 1]")
        return threshold


class _NoDuplicateKeysLoader(yaml.SafeLoader):
    """``SafeLoader`` that also refuses duplicate mapping keys."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Hashable, Any]:
        seen: set[Hashable] = set()
        for key_node, _ in node.value:
            # The PyYAML stubs leave construct_object and parse untyped.
            key = cast("Hashable", self.construct_object(key_node, deep=deep))  # pyright: ignore[reportUnknownMemberType]
            if key in seen:
                raise ConfigError("duplicate key in YAML")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def _refuse_anchors_and_aliases(text: str) -> None:
    events = cast("Iterable[object]", yaml.parse(text, Loader=yaml.SafeLoader))  # pyright: ignore[reportUnknownMemberType]
    for event in events:
        if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None) is not None:
            raise ConfigError("YAML anchors and aliases are not allowed")


def load_yaml(path: Path, *, max_bytes: int = MAX_YAML_BYTES) -> object:
    """Read one YAML document. Missing, oversize, empty or malformed files raise ``ConfigError``."""
    try:
        if path.stat().st_size > max_bytes:
            raise ConfigError("YAML file too large")
        with path.open("rb") as handle:
            raw = handle.read(max_bytes + 1)
    except OSError as error:
        raise ConfigError("YAML file cannot be read") from error
    if len(raw) > max_bytes:
        raise ConfigError("YAML file too large")
    try:
        text = raw.decode("utf-8")
        _refuse_anchors_and_aliases(text)
        data: object = yaml.load(text, Loader=_NoDuplicateKeysLoader)  # noqa: S506  # a SafeLoader subclass
    except (UnicodeDecodeError, yaml.YAMLError) as error:
        raise ConfigError("YAML file is malformed") from error
    if data is None:
        raise ConfigError("YAML file is empty")
    return data


def load_config(path: Path) -> FirewallConfig:
    try:
        return FirewallConfig.model_validate(load_yaml(path))
    except ValueError as error:
        raise ConfigError("firewall config is invalid") from error
