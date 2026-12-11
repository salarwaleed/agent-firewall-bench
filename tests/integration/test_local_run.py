"""Table B's harness end to end with a scripted stand-in for the model: no server, no download.

The stand-in reads the balance once, then answers. That is enough to check that the firewall sits
in AgentDojo's tool loop, that case files are written one per case and resumed, that the deadline
leaves cases missing rather than filled in, and that the merge refuses anything incomplete.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.types import ChatAssistantMessage, ChatMessage, text_content_block_from_string

from agent_firewall_bench.bench import configurations, local_run, report, runner, settings
from agent_firewall_bench.bench.agents import local, smoke

SECONDS = 1125.0  # the slowest t the rule still publishes: 4 user tasks, k = 1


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
    def __init__(self, address: str = "http://127.0.0.1:8765/v1/", failed: bool = False) -> None:
        self.address, self.failed = address, failed

    def take(self) -> dict[str, Any]:
        return {
            "model_requests": 2,
            "model_requests_failed": 2 if self.failed else 0,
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
) -> tuple[int, int]:
    return local_run.run_cases(
        rule, settings.load_local_lock(), chosen, tasks, cases,
        detector=configurations.heuristic, client=client or FakeClient(), llm=ScriptedModel(),
        deadline=deadline, log=lambda _line: None,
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
    for change, expected in [
        ({"error": "RuntimeError"}, "raised RuntimeError"),
        ({"model_requests_failed": 2}, "every model request failed"),
        ({"addresses": ["http://10.0.0.1:80/v1/"]}, "an address other than"),
        ({"slice_sha256": "0" * 64}, "another slice sha256"),
    ]:
        first.write_text(json.dumps({**json.loads(saved), **change}), encoding="utf-8")
        document, problems = local_run.merge(shards, rule, lock)
        assert document is None and len(problems) == 1 and expected in problems[0], change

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
