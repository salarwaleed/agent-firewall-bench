"""REQ 24 and 25: the CI workflow is hardened and every install is locked."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any, cast

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
FULL_SHA = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")


def _workflow() -> dict[Any, Any]:
    return cast(dict[Any, Any], yaml.safe_load(WORKFLOW.read_text(encoding="utf-8")))


def _steps(workflow: dict[Any, Any]) -> list[dict[str, Any]]:
    return [step for job in workflow["jobs"].values() for step in job["steps"]]


def test_workflow_rules() -> None:
    workflow = _workflow()
    # YAML 1.1 reads the bare key `on` as the boolean True.
    triggers = workflow.get("on", workflow.get(True))
    assert isinstance(triggers, dict)
    assert set(cast(dict[str, Any], triggers)) == {"push", "pull_request"}

    assert workflow["permissions"] == {"contents": "read"}

    for name, job in workflow["jobs"].items():
        assert isinstance(job.get("timeout-minutes"), int), f"job {name} has no timeout-minutes"

    steps = _steps(workflow)
    uses = [step["uses"] for step in steps if "uses" in step]
    assert uses, "workflow uses no actions"
    unpinned = [ref for ref in uses if not FULL_SHA.match(ref)]
    assert unpinned == [], "every action must be pinned to a 40-character commit ID"

    checkouts = [step for step in steps if step.get("uses", "").startswith("actions/checkout@")]
    assert checkouts, "workflow never checks out the code"
    for step in checkouts:
        assert step.get("with", {}).get("persist-credentials") is False


def test_every_install_is_uv_sync_locked() -> None:
    runs = [step["run"] for step in _steps(_workflow()) if "run" in step]
    syncs = [run for run in runs if "uv sync" in run]
    assert syncs, "workflow never installs the project"
    assert all("--locked" in run for run in syncs)
    assert not [run for run in runs if "pip install" in run]


def test_lock_file_carries_hashes() -> None:
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    missing = [
        f"{package['name']} {package.get('version', '')}"
        for package in lock["package"]
        if "registry" in package.get("source", {})
        for artifact in [package.get("sdist"), *package.get("wheels", [])]
        if artifact is not None and not str(artifact.get("hash", "")).startswith("sha256:")
    ]
    assert missing == []
    assert any("registry" in package.get("source", {}) for package in lock["package"])
