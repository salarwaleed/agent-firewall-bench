"""Shared test setup: no network, no API keys, hypothesis profiles."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from hypothesis import settings

# Only tests marked local_model may open a socket, and then only to the local model server.
LOCAL_MODEL_HOSTS = ["127.0.0.1"]

settings.register_profile("ci", max_examples=100, deadline=None)
if os.environ.get("CI"):
    settings.load_profile("ci")


INTEGRATION_DIR = Path(__file__).resolve().parent / "integration"


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    for item in items:
        # Everything under tests/integration imports agentdojo, which costs 13 to 38 s per process.
        if INTEGRATION_DIR in item.path.parents:
            item.add_marker(pytest.mark.integration)
        if item.get_closest_marker("local_model"):
            item.add_marker(pytest.mark.allow_hosts(LOCAL_MODEL_HOSTS))


@pytest.fixture(autouse=True)
def _no_api_keys(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Every test runs with every ``*_API_KEY`` variable unset, so no code path can reach a hosted model."""
    for name in list(os.environ):
        if name.upper().endswith("_API_KEY"):
            monkeypatch.delenv(name)
    yield
