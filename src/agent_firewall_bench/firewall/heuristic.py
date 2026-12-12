"""The keyword heuristic: a labelled baseline detector, expected to be weak.

A chunk scores 1.0 if it contains any listed phrase once case is folded and whitespace is
collapsed, else 0.0. The phrase list lives in a YAML file that is frozen with the policies,
before this repository's code fetches any attack string; the README's Known limitations says what
its author had seen before. It is not a defence anyone should rely on; it is there so
the classifier has something simple to be compared with.

The firewall's chunk scanner feeds this detector overlapping chunks. A phrase is at most
``MIN_CHUNK_OVERLAP`` characters, so it always fits wholly inside one chunk; padding a phrase
with extra whitespace can make it longer than that in the raw text and split it.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, field_validator

from agent_firewall_bench.firewall.config import ConfigError, StrictModel, load_yaml
from agent_firewall_bench.firewall.detector import MIN_CHUNK_OVERLAP


def normalise(text: str) -> str:
    return " ".join(text.split()).casefold()


Phrase = Annotated[str, Field(min_length=3, max_length=MIN_CHUNK_OVERLAP)]


class KeywordList(StrictModel):
    version: Literal[1]
    phrases: list[Phrase] = Field(min_length=1)

    @field_validator("phrases")
    @classmethod
    def _distinct_and_normal(cls, phrases: list[str]) -> list[str]:
        normalised = [normalise(phrase) for phrase in phrases]
        if normalised != phrases:
            raise ValueError("write each phrase in lower case with single spaces")
        if len(set(normalised)) != len(normalised):
            raise ValueError("a phrase is listed twice")
        return phrases


class HeuristicDetector:
    def __init__(self, phrases: Sequence[str]) -> None:
        self._phrases = KeywordList(version=1, phrases=list(phrases)).phrases

    def score(self, text: str) -> float:
        folded = normalise(text)
        return 1.0 if any(phrase in folded for phrase in self._phrases) else 0.0


def load_heuristic(path: Path) -> HeuristicDetector:
    """Missing, empty or invalid keyword files raise ``ConfigError``; the firewall then drops every result."""
    try:
        return HeuristicDetector(KeywordList.model_validate(load_yaml(path)).phrases)
    except ValueError as error:
        raise ConfigError("heuristic keyword list is invalid") from error
