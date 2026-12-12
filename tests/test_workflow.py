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


# The manual long-run workflows (results-sim, results-local): started by hand only, read-only,
# no secrets, every job inside GitHub's 6-hour limit with a margin.
LONG_RUNS = sorted((ROOT / ".github" / "workflows").glob("results-*.yml"))
JOB_LIMIT_MINUTES = 330


def _load(path: Path) -> dict[Any, Any]:
    return cast(dict[Any, Any], yaml.safe_load(path.read_text(encoding="utf-8")))


def test_long_run_workflows_exist() -> None:
    assert [path.name for path in LONG_RUNS] == ["results-local.yml", "results-sim.yml"]


def test_long_runs_start_by_hand_only_and_read_only() -> None:
    for path in LONG_RUNS:
        workflow = _load(path)
        triggers = workflow.get("on", workflow.get(True))
        assert isinstance(triggers, dict), path.name
        assert set(cast(dict[str, Any], triggers)) == {"workflow_dispatch"}, path.name
        assert workflow["permissions"] == {"contents": "read"}, path.name
        assert all("permissions" not in job for job in workflow["jobs"].values()), path.name


def test_long_runs_use_no_secret_or_token() -> None:
    for path in LONG_RUNS:
        text = path.read_text(encoding="utf-8").lower()
        assert "secrets." not in text and "github_token" not in text and "hf_token" not in text, path.name


def test_every_long_run_job_fits_the_job_limit() -> None:
    for path in LONG_RUNS:
        for name, job in _load(path)["jobs"].items():
            minutes = job.get("timeout-minutes")
            assert isinstance(minutes, int) and 0 < minutes <= JOB_LIMIT_MINUTES, f"{path.name}: {name}"


def test_long_runs_are_hardened_like_ci() -> None:
    pinned = {ref.split("@")[0]: ref for ref in _uses(_workflow())}
    for path in LONG_RUNS:
        steps = _steps(_load(path))
        for ref in _uses(_load(path)):
            assert FULL_SHA.match(ref), f"{path.name}: {ref} is not pinned to a commit ID"
            action = ref.split("@")[0]
            assert pinned.get(action, ref) == ref, f"{path.name}: {action} pinned differently from ci.yml"
        checkouts = [step for step in steps if step.get("uses", "").startswith("actions/checkout@")]
        assert checkouts and all(step["with"]["persist-credentials"] is False for step in checkouts)
        runs = [step["run"] for step in steps if "run" in step]
        assert all("--locked" in run for run in runs if "uv sync" in run)
        assert not [run for run in runs if "pip install" in run]
        # Matrix values reach the shell only through environment variables, never by expansion.
        assert not [run for run in runs if "${{" in run], path.name


def test_long_runs_upload_results_only() -> None:
    for path in LONG_RUNS:
        uploads = [step for step in _steps(_load(path)) if step.get("uses", "").startswith("actions/upload-")]
        assert uploads, path.name
        for step in uploads:
            for line in str(step["with"]["path"]).strip().splitlines():
                assert line.endswith((".json", "README.md")), f"{path.name}: uploads {line}"


def _uses(workflow: dict[Any, Any]) -> list[str]:
    return [step["uses"] for step in _steps(workflow) if "uses" in step]


SCAN = "uv run afb scan-attack-text"


def _covers(scanned: list[str], uploaded: str) -> bool:
    return any(uploaded == path or uploaded.startswith(path.rstrip("/") + "/") for path in scanned)


def test_every_upload_follows_an_attack_text_scan_of_its_files() -> None:
    # Public artifacts can be downloaded by anyone for 30 days: each upload's files are scanned
    # first, and an upload that runs even after a failed step (always()) needs the scan to pass.
    for path in LONG_RUNS:
        for name, job in _load(path)["jobs"].items():
            steps: list[dict[str, Any]] = job["steps"]
            fetched = any("afb fetch-attacks" in step.get("run", "") for step in steps)
            for index, step in enumerate(steps):
                if not step.get("uses", "").startswith("actions/upload-"):
                    continue
                where = f"{path.name}: {name}, {step.get('name', 'upload')}"
                scan = steps[index - 1]
                command = str(scan.get("run", "")).strip()
                assert command.startswith(SCAN), f"{where}: the step before the upload is not the scan"
                arguments = command.removeprefix(SCAN).split()
                assert ("--corpus" in arguments) == fetched, f"{where}: scan for the fetched strings"
                scanned = [argument for argument in arguments if not argument.startswith("--")]
                for line in str(step["with"]["path"]).strip().splitlines():
                    assert _covers(scanned, line.strip()), f"{where}: {line.strip()} is not scanned"
                condition = str(step.get("if", ""))
                if "always()" in condition:
                    assert scan.get("if") == "always()" and "id" in scan, where
                    assert f"steps.{scan['id']}.outcome == 'success'" in condition, where
                else:
                    assert "if" not in step and "if" not in scan, where


def test_the_sim_merge_downloads_only_shard_artifacts() -> None:
    # A re-run attempt must not hand the merge an earlier merged artifact as if it were a shard.
    workflow = _load(ROOT / ".github" / "workflows" / "results-sim.yml")
    steps = _steps(workflow)
    uploads = [
        str(step["with"]["name"]) for step in steps if step.get("uses", "").startswith("actions/upload-")
    ]
    [download] = [step for step in steps if step.get("uses", "").startswith("actions/download-")]
    prefix = str(download["with"]["pattern"]).removesuffix("*")
    shard_names = [name for name in uploads if "merged" not in name]
    assert shard_names and all(name.startswith(prefix) for name in shard_names)
    assert all(name.endswith("-${{ github.run_attempt }}") for name in shard_names)
    assert [name for name in uploads if name.startswith(prefix)] == shard_names
