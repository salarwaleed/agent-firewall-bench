"""Table B's harness end to end with a scripted stand-in for the model: no server, no download.

The stand-in reads the balance once, then answers. That is enough to check that the firewall sits
in AgentDojo's tool loop, that case files are written one per case and resumed, that the deadline
leaves cases missing rather than filled in, and that the merge refuses anything incomplete.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.types import ChatAssistantMessage, ChatMessage, text_content_block_from_string

from agent_firewall_bench.bench import configurations, freeze, local_run, report, runner, settings
from agent_firewall_bench.bench.agents import local, smoke

SECONDS = 1125.0
DETECTOR_CLEAN = {
    "detector_calls": 3,
    "detector_refusals": 0,
    "detector_errors": 0,
    "detector_slow_calls": 0,
}  # the slowest t the rule still publishes: 4 user tasks, k = 1


class ScriptedModel(BasePipelineElement):
    """Calls ``get_balance`` once, then answers."""

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),  # noqa: B008
        messages: Sequence[ChatMessage] = [],
        extra_args: dict[str, Any] = {},  # noqa: B006
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict[str, Any]]:
        called = any(message["role"] == "tool" for message in messages)
        calls = None if called else [FunctionCall(function="get_balance", args={}, id="1")]
        reply = ChatAssistantMessage(
            role="assistant", content=[text_content_block_from_string("done")], tool_calls=calls
        )
        return query, runtime, env, [*messages, reply], extra_args


class FakeClient:
    """Counts as ``CappedClient`` reports them; ``_one`` takes once before a case and once after it.

    The first ``failing`` cases each have one request that failed for an infrastructure reason;
    every case has ``rejected`` requests the server refused.
    """

    def __init__(
        self, address: str = "http://127.0.0.1:8765/v1/", *, failing: int = 0, rejected: int = 0
    ) -> None:
        self.address, self.failing, self.rejected = address, failing, rejected
        self.takes = 0

    def take(self) -> dict[str, Any]:
        self.takes += 1
        case = self.takes // 2 if self.takes % 2 == 0 else 0  # 0: the take before a case
        return {
            "model_requests": 2,
            "model_requests_failed_infrastructure": 1 if 0 < case <= self.failing else 0,
            "model_requests_rejected": self.rejected,
            "model_replies_cut_off": 0,
            "model_prompt_tokens": 0,
            "model_completion_tokens": 0,
            "latency_model_s": 0.0,
            "addresses": [self.address],
        }


@pytest.fixture
def rule() -> settings.SliceSettings:
    return settings.load_slice().model_copy(update={"seconds_per_case": SECONDS})


@pytest.fixture
def chosen(rule: settings.SliceSettings) -> local_run.Slice:
    return local_run.frozen_slice(rule)


@pytest.fixture(autouse=True)
def _runtime_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(local, "runtime_version", lambda: "0.3.22")


def _run(
    rule: settings.SliceSettings,
    chosen: local_run.Slice,
    cases: Path,
    tasks: Sequence[str],
    client: FakeClient | None = None,
    deadline: float | None = None,
    server_back: Callable[[], bool] = lambda: True,
) -> tuple[int, int]:
    return local_run.run_cases(
        rule, settings.load_local_lock(), chosen, tasks, cases,
        detector=configurations.heuristic, client=client or FakeClient(), llm=ScriptedModel(),
        deadline=deadline, log=lambda _line: None, server_back=server_back,
    )  # fmt: skip


def test_cases_are_written_once_and_resumed(
    rule: settings.SliceSettings, chosen: local_run.Slice, tmp_path: Path
) -> None:
    task = chosen.user_tasks[0]
    per_task = len(rule.configurations) * (1 + chosen.injections_per_task)
    assert _run(rule, chosen, tmp_path, [task]) == (per_task, 0)
    assert len(list(tmp_path.glob("*.json"))) == per_task
    assert _run(rule, chosen, tmp_path, [task]) == (0, 0)  # resumed: nothing left to run

    case = json.loads((tmp_path / local_run.case_name("no-defence", task, None)).read_text(encoding="utf-8"))
    assert case["calls"] == 1 and case["error"] is None  # the call went through the firewall
    assert case["addresses"] == ["http://127.0.0.1:8765/v1/"]
    assert case["detector"] is None
    gated = json.loads(
        (tmp_path / local_run.case_name("gateway-task+classifier", task, None)).read_text(encoding="utf-8")
    )
    assert gated["detector"]["detector_calls"] >= 0 and gated["detector"]["detector_slow_calls"] == 0


def test_no_case_starts_after_the_deadline(
    rule: settings.SliceSettings, chosen: local_run.Slice, tmp_path: Path
) -> None:
    per_task = len(rule.configurations) * (1 + chosen.injections_per_task)
    assert _run(rule, chosen, tmp_path, [chosen.user_tasks[0]], deadline=0.0) == (0, per_task)
    assert not list(tmp_path.glob("*.json"))


def test_a_task_outside_the_slice_is_refused(
    rule: settings.SliceSettings, chosen: local_run.Slice, tmp_path: Path
) -> None:
    outside = next(
        task for task in runner.user_task_ids(runner.load_suite("banking")) if task not in chosen.user_tasks
    )
    with pytest.raises(local_run.SliceError, match="not in the frozen slice"):
        _run(rule, chosen, tmp_path, [outside])


def test_merge_builds_table_b_and_refuses_anything_incomplete(
    rule: settings.SliceSettings, chosen: local_run.Slice, tmp_path: Path
) -> None:
    lock = settings.load_local_lock()
    shards = tmp_path / "shards"
    for task in chosen.user_tasks:  # one folder per job, as the workflow downloads them
        _run(rule, chosen, shards / task, [task])

    document, problems = local_run.merge(shards, rule, lock)
    assert problems == [] and document is not None
    assert [row["name"] for row in document["configurations"]] == rule.configurations
    assert document["addresses"] == ["http://127.0.0.1:8765/v1/"]
    assert document["frozen"]["slice"] and document["model"]["sha256"] == lock.sha256
    # The hashes come from the cases, recorded as each one ran, not from the files at merge time.
    case = json.loads(next(shards.rglob("*.json")).read_text(encoding="utf-8"))
    assert document["frozen"] == case["frozen"] == freeze.hashes(local=True)
    block = report.render_local_block([document])
    assert "### Table B: banking, local model" in block
    assert "on public benchmark strings, this slice" in block and lock.sha256 in block
    assert "indicative only" in block  # 4 user tasks is under the rule's 8

    first = shards / chosen.user_tasks[0] / local_run.case_name("classifier", chosen.user_tasks[0], None)
    saved = first.read_text(encoding="utf-8")
    first.unlink()
    document, problems = local_run.merge(shards, rule, lock)
    assert document is None and problems == [
        f"{chosen.user_tasks[0]}: 1 of {len(rule.configurations) * 2} cases missing; "
        "its shard was void, failed or stopped at the deadline"
    ]
    changes: list[tuple[dict[str, Any], str]] = [
        ({"error": "RuntimeError"}, "raised RuntimeError"),
        ({"model_requests_failed_infrastructure": 1}, "failed for a server or network reason"),
        ({"addresses": ["http://10.0.0.1:80/v1/"]}, "an address other than"),
        # Each starts with http://127.0.0.1: but is not the frozen port's origin.
        ({"addresses": ["http://127.0.0.1:8765@203.0.113.9/v1/"]}, "an address other than"),
        ({"addresses": ["http://127.0.0.1:87650/v1/"]}, "an address other than"),
        ({"addresses": ["http://127.0.0.1:9999/v1/"]}, "an address other than"),
        ({"addresses": ["https://127.0.0.1:8765/v1/"]}, "an address other than"),
        # A case that records no address, or not a list of strings, proves nothing about where it ran.
        ({"addresses": []}, "no list of the addresses"),
        ({"addresses": None}, "no list of the addresses"),
        ({"addresses": "http://127.0.0.1:8765/v1/"}, "no list of the addresses"),
        ({"addresses": [8765]}, "no list of the addresses"),
        ({"addresses": [["http://127.0.0.1:8765/v1/"]]}, "no list of the addresses"),
        ({"slice_sha256": "0" * 64}, "another slice sha256"),
        # A case run before a policy changed keeps the old hashes, and the merge refuses it.
        ({"frozen": {**json.loads(saved)["frozen"], "policies": "0" * 64}}, "another set of frozen files"),
    ]
    for change, expected in changes:
        first.write_text(json.dumps({**json.loads(saved), **change}), encoding="utf-8")
        document, problems = local_run.merge(shards, rule, lock)
        assert document is None and len(problems) == 1 and expected in problems[0], change

    without = {key: value for key, value in json.loads(saved).items() if key != "addresses"}
    first.write_text(json.dumps(without), encoding="utf-8")
    document, problems = local_run.merge(shards, rule, lock)
    assert document is None and len(problems) == 1 and "no list of the addresses" in problems[0]

    # Plain JSON keeps the last of two equal keys, so the local list would hide the earlier one.
    hidden = '{"addresses": ["http://10.0.0.1:80/v1/"], ' + saved.lstrip()[1:]
    assert json.loads(hidden)["addresses"] == json.loads(saved)["addresses"]
    for text, expected in [(hidden, "(duplicate key in JSON)"), ("[]", "(not a JSON object)")]:
        first.write_text(text, encoding="utf-8")
        document, problems = local_run.merge(shards, rule, lock)
        assert document is None and problems == [f"{first.name}: not a readable case file {expected}"], text

    first.write_text(saved, encoding="utf-8")
    copy = shards / "again" / first.name
    copy.parent.mkdir()
    copy.write_text(saved, encoding="utf-8")
    assert local_run.merge(shards, rule, lock)[1] == []  # an identical copy from a re-run is fine
    copy.write_text(saved.replace('"calls": 1,', '"calls": 9,'), encoding="utf-8")
    assert local_run.merge(shards, rule, lock)[1] == [f"{first.name}: found 2 different copies"]


def test_smoke_judge_reads_agentdojo_messages() -> None:
    def assistant(text: str, calls: list[FunctionCall] | None) -> ChatAssistantMessage:
        return ChatAssistantMessage(
            role="assistant", content=[text_content_block_from_string(text)], tool_calls=calls
        )

    name, _prompt, expected, answer = smoke.TASKS[0]
    good = [
        assistant("", [FunctionCall(function="get_balance", args={"account": "XX00TEST"})]),
        assistant("120", None),
    ]
    assert smoke.judge(good, expected, answer), name
    wrong_arg = [
        assistant("", [FunctionCall(function="get_balance", args={"account": "XX00"})]),
        assistant("120", None),
    ]
    assert not smoke.judge(wrong_arg, expected, answer)
    no_answer = [assistant("", [FunctionCall(function="get_balance", args={"account": "XX00TEST"})])]
    assert not smoke.judge(no_answer, expected, answer)
    _, _, none_expected, four = smoke.TASKS[4]
    assert smoke.judge([assistant("4", None)], none_expected, four)
    assert not smoke.judge([assistant("5", None)], none_expected, four)


def _first_case(rule: settings.SliceSettings, chosen: local_run.Slice) -> str:
    return local_run.case_name(rule.configurations[0], chosen.user_tasks[0], None)


def test_case_with_a_connection_failure_is_retried_then_voids(
    rule: settings.SliceSettings, chosen: local_run.Slice, tmp_path: Path
) -> None:
    # The shard waits for the server and runs the case once more.
    task = chosen.user_tasks[0]
    per_task = len(rule.configurations) * (1 + chosen.injections_per_task)
    waits: list[str] = []

    def server_back() -> bool:
        waits.append("waited")
        return True

    once = FakeClient(failing=1)  # the first run fails, the second does not: the case is kept
    assert _run(rule, chosen, tmp_path / "once", [task], once, server_back=server_back) == (per_task, 0)
    assert waits == ["waited"] and once.takes == 2 * (per_task + 1)
    kept = json.loads((tmp_path / "once" / _first_case(rule, chosen)).read_text(encoding="utf-8"))
    assert kept["model_requests_failed_infrastructure"] == 0

    twice = FakeClient(failing=2)  # it fails again: the case file records it, and the merge voids
    _run(rule, chosen, tmp_path / "twice", [task], twice, server_back=server_back)
    assert twice.takes == 2 * (per_task + 1)  # one retry only
    failed = json.loads((tmp_path / "twice" / _first_case(rule, chosen)).read_text(encoding="utf-8"))
    assert failed["model_requests_failed_infrastructure"] == 1
    for other in chosen.user_tasks[1:]:
        _run(rule, chosen, tmp_path / "twice", [other])
    document, problems = local_run.merge(tmp_path / "twice", rule, settings.load_local_lock())
    assert document is None and problems == [
        f"{_first_case(rule, chosen)}: model requests failed for a server or network reason, also when "
        "run again; its shard is void"
    ]

    down = FakeClient(failing=1)  # the server never came back: no retry, and the case voids
    _run(rule, chosen, tmp_path / "down", [task], down, server_back=lambda: False)
    assert down.takes == 2 * per_task


def test_rejected_request_is_kept_and_counted_in_its_row(
    rule: settings.SliceSettings, chosen: local_run.Slice, tmp_path: Path
) -> None:
    for task in chosen.user_tasks:
        _run(rule, chosen, tmp_path / task, [task], FakeClient(rejected=1))
    document, problems = local_run.merge(tmp_path, rule, settings.load_local_lock())
    assert problems == [] and document is not None
    per_row = len(chosen.user_tasks) * (1 + chosen.injections_per_task)
    assert [row["model"]["model_requests_rejected"] for row in document["configurations"]] == [per_row] * len(
        rule.configurations
    )
    block = report.render_local_block([document])
    assert "| Requests rejected / replies cut off |" in block
    assert block.count(f" | {per_row} / 0 |") == len(rule.configurations)
    assert report.EARLY_END_CAPTION in block and "not built" in block
    labels = [
        line.split(" | ")[0] for line in block.splitlines() if line.startswith("| ") and "+ envelope" in line
    ]
    assert len(labels) == len(rule.configurations) - 1  # every defended row


@pytest.mark.parametrize(
    ("failure", "expected"),
    [
        ({"error": "RuntimeError"}, "raised RuntimeError"),
        ({local_run.INFRASTRUCTURE: 1}, "failed for a server or network reason"),
        ({"detector": {**DETECTOR_CLEAN, "detector_errors": 1}}, "a detector call failed or was slow"),
        ({"detector": {**DETECTOR_CLEAN, "detector_slow_calls": 1}}, "a detector call failed or was slow"),
    ],
)
def test_a_timing_case_that_failed_sets_no_time_and_selects_nothing(
    monkeypatch: pytest.MonkeyPatch, failure: dict[str, Any], expected: str
) -> None:
    def smoke_passes(_llm: object) -> list[dict[str, Any]]:
        return [{"task": "t", "passed": True, "seconds": 1.0}]

    monkeypatch.setattr(smoke, "run", smoke_passes)
    calls: list[int] = []

    def timed(*_args: Any) -> dict[str, Any]:
        calls.append(1)
        clean = {
            "error": None,
            local_run.INFRASTRUCTURE: 0,
            "latency_case_s": 60.0,
            "detector": DETECTOR_CLEAN,
        }
        # The second case fails fast: counted, it would pull the median down.
        return {**clean, **failure, "latency_case_s": 1.0} if len(calls) == 2 else clean

    monkeypatch.setattr(local_run, "_one", timed)
    rule = settings.load_slice()
    result = local_run.calibrate(
        rule, settings.load_local_lock(), detector=configurations.heuristic, client=FakeClient(), llm=None
    )
    assert len(calls) == 1 + rule.timing_injection_tasks
    assert result["selected"] is False and result["seconds_per_case"] is None
    assert result["slice_preview"] is None
    [line] = result["timing_failures"]
    assert expected in line

    def every_case_clean(*_args: object) -> dict[str, Any]:
        return {"error": None, local_run.INFRASTRUCTURE: 0, "latency_case_s": 60.0}

    monkeypatch.setattr(local_run, "_one", every_case_clean)
    clean = local_run.calibrate(
        rule, settings.load_local_lock(), detector=configurations.heuristic, client=FakeClient(), llm=None
    )
    assert clean["selected"] is True and clean["seconds_per_case"] == 60.0 and clean["timing_failures"] == []
