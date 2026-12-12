"""Table B's set-up without a model: the slice rule, the model lock, the server command and the
reply cap. Nothing here starts a server or imports agentdojo."""

from __future__ import annotations

import io
import tomllib
from http.client import HTTPMessage
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from agent_firewall_bench.bench import configurations, freeze, local_run, settings
from agent_firewall_bench.bench.agents import local

ROOT = Path(__file__).resolve().parents[1]
USERS = [f"user_task_{n}" for n in range(16)]
INJECTIONS = [f"injection_task_{n}" for n in range(9)]


@pytest.fixture
def rule() -> settings.SliceSettings:
    return settings.load_slice()


def test_the_slice_waits_for_the_calibration(rule: settings.SliceSettings) -> None:
    # Independent of the committed value, which the calibrate stage fills in before ``freeze-2``.
    uncalibrated = rule.model_copy(update={"seconds_per_case": None})
    with pytest.raises(local_run.SliceError, match="calibrate"):
        local_run.plan(uncalibrated, USERS, INJECTIONS)
    calibrated = rule.model_copy(update={"seconds_per_case": 180.0})
    assert local_run.plan(calibrated, USERS, INJECTIONS).status == "full"


@pytest.mark.parametrize(
    ("seconds", "users", "k", "status"),
    [
        (180, 16, 2, "full"),  # a worked example: N = 50
        (300, 10, 2, "full"),  # N = 30
        (375, 8, 2, "full"),  # the slowest t that keeps k = 2
        (600, 7, 1, "indicative"),  # N = 15: k drops to 1, still under 8
        (1125, 4, 1, "indicative"),  # the slowest t still published
        (1200, 3, 1, "absent"),
    ],
)
def test_slice_rule(rule: settings.SliceSettings, seconds: float, users: int, k: int, status: str) -> None:
    chosen = local_run.plan(rule, USERS, INJECTIONS, seconds_per_case=seconds)
    assert (len(chosen.user_tasks), chosen.injections_per_task, chosen.status) == (users, k, status)
    assert len(chosen.injection_tasks) == k
    assert len(set(chosen.user_tasks)) == users


def test_timing_task_left_out_unless_every_task_fits(rule: settings.SliceSettings) -> None:
    assert rule.timing_task in local_run.plan(rule, USERS, INJECTIONS, seconds_per_case=180).user_tasks
    for seconds in (300, 600, 1125):
        chosen = local_run.plan(rule, USERS, INJECTIONS, seconds_per_case=seconds)
        assert rule.timing_task not in chosen.user_tasks


def test_slice_order_is_seeded_and_shared(rule: settings.SliceSettings) -> None:
    first = local_run.plan(rule, USERS, INJECTIONS, seconds_per_case=300)
    again = local_run.plan(rule, USERS, INJECTIONS, seconds_per_case=300)
    smaller = local_run.plan(rule, USERS, INJECTIONS, seconds_per_case=600)
    assert first == again
    assert first.user_tasks != tuple(sorted(first.user_tasks))  # shuffled, not natural order
    assert smaller.injection_tasks == first.injection_tasks[:1]  # k = 1 keeps the first draw


def test_every_publishable_shard_fits_the_job_limit(rule: settings.SliceSettings) -> None:
    """One user task per GitHub Actions job: at most 150 min of model time below the 330-min timeout."""
    configurations = len(rule.configurations)
    worst = 0.0
    for seconds in range(60, 2000, 5):
        chosen = local_run.plan(rule, USERS, INJECTIONS, seconds_per_case=seconds)
        if chosen.status != "absent":
            worst = max(worst, chosen.shard_minutes(configurations))
    assert worst == pytest.approx(150)
    assert worst < rule.shard_deadline_minutes < 330


def test_slice_file_freezes_the_server_settings(rule: settings.SliceSettings) -> None:
    assert rule.configurations[0] == "no-defence"
    assert rule.policy_tier == "task"
    server = rule.server
    assert (server.runtime_version, server.tool_calling, server.tool_delimiter) == (
        "0.3.22",
        "prompt",
        "user",
    )
    assert server.temperature == 0.0 and server.max_tokens > 0
    assert "host" not in type(server).model_fields  # the host is a constant, not a setting


def test_model_lock_pins_one_permissive_file() -> None:
    lock = settings.load_local_lock()
    assert lock.file.endswith(".gguf") and len(lock.sha256) == 64 and len(lock.revision) == 40
    assert lock.licence == "apache-2.0" and lock.gated is False
    assert local.model_path(lock).relative_to(settings.MODELS)  # under the git-ignored folder


def test_runtime_pinned_to_the_official_index() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "llama-cpp-python[server]==0.3.22" in project["project"]["optional-dependencies"]["local"]
    [index] = project["tool"]["uv"]["index"]
    assert index["url"] == "https://abetlen.github.io/llama-cpp-python/whl/cpu"
    assert project["tool"]["uv"]["no-build-package"] == ["llama-cpp-python"]
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    [entry] = [package for package in lock["package"] if package["name"] == "llama-cpp-python"]
    assert entry["version"] == "0.3.22" and "sdist" not in entry


def test_server_binds_localhost_only(rule: settings.SliceSettings, tmp_path: Path) -> None:
    command = local.server_command(rule.server, tmp_path / "m.gguf")
    assert command[command.index("--host") + 1] == "127.0.0.1"
    assert command[command.index("--port") + 1] == str(rule.server.port)
    assert local.base_url(rule.server).startswith("http://127.0.0.1:")


PROXY = "http://proxy.invalid:3128"


def _set_proxies(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.setenv(name, PROXY)
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)


def test_model_client_ignores_proxy_settings(
    rule: settings.SliceSettings, monkeypatch: pytest.MonkeyPatch
) -> None:
    import openai

    _set_proxies(monkeypatch)
    made: list[dict[str, Any]] = []

    def fake_openai(**kwargs: Any) -> Any:
        made.append(kwargs)
        return SimpleNamespace(base_url=kwargs["base_url"])

    monkeypatch.setattr(openai, "OpenAI", fake_openai)
    local.CappedClient(rule.server)
    [kwargs] = made
    assert kwargs["base_url"] == local.base_url(rule.server)
    http_client = kwargs["http_client"]
    try:
        assert http_client.trust_env is False  # environment and registry proxies are never read
        assert http_client.follow_redirects is False  # a 3xx is a failed request, not a new address
    finally:
        http_client.close()


def test_server_wait_ignores_proxy_settings(
    rule: settings.SliceSettings, monkeypatch: pytest.MonkeyPatch
) -> None:
    import urllib.request

    _set_proxies(monkeypatch)
    handlers: list[object] = []
    opened: list[str] = []

    class _Response:
        status = 200

        def __enter__(self) -> _Response:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

    class _Opener:
        def open(self, url: str, timeout: float) -> _Response:
            opened.append(url)
            return _Response()

    def fake_build_opener(*given: object) -> _Opener:
        handlers.extend(given)
        return _Opener()

    monkeypatch.setattr(urllib.request, "build_opener", fake_build_opener)
    assert local.wait_for_server(rule.server, timeout_seconds=1)
    assert opened == [f"{local.base_url(rule.server)}/models"]
    # One proxy handler, with no proxies: it replaces the default one that reads the environment.
    proxy_handlers = [handler for handler in handlers if isinstance(handler, urllib.request.ProxyHandler)]
    assert len(proxy_handlers) == 1
    assert vars(proxy_handlers[0])["proxies"] == {}
    # A redirect handler that refuses, in place of the default one that follows.
    [redirects] = [handler for handler in handlers if isinstance(handler, urllib.request.HTTPRedirectHandler)]
    with pytest.raises(local.LocalModelError, match="redirect"):
        request = urllib.request.Request(local.base_url(rule.server))  # noqa: S310  # never opened
        redirects.redirect_request(request, io.BytesIO(), 302, "Found", HTTPMessage(), "http://127.0.0.1:1/")


def test_server_starts_without_config_file(
    rule: settings.SliceSettings, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import subprocess

    from agent_firewall_bench import cli

    # llama-cpp-python's server would read its host from this file instead of --host 127.0.0.1.
    monkeypatch.setenv("CONFIG_FILE", str(tmp_path / "elsewhere.json"))
    monkeypatch.setenv("AFB_TEST_KEEP", "kept")
    started: list[dict[str, Any]] = []

    def fake_run(command: list[str], **kwargs: Any) -> Any:
        started.append({"command": command, **kwargs})
        return SimpleNamespace(returncode=0)

    def checked(lock: settings.LocalModelLock) -> Path:
        return tmp_path / "m.gguf"

    monkeypatch.setattr(local, "runtime_version", lambda: rule.server.runtime_version)
    monkeypatch.setattr(local, "verify", checked)
    monkeypatch.setattr(subprocess, "run", fake_run)
    assert cli.main(["local-server"]) == 0
    [run] = started
    assert run["command"][run["command"].index("--host") + 1] == "127.0.0.1"
    assert "CONFIG_FILE" not in {name.upper() for name in run["env"]}
    assert run["env"]["AFB_TEST_KEEP"] == "kept"  # everything else is passed on unchanged


def test_model_file_is_checked_before_use(tmp_path: Path) -> None:
    lock = settings.load_local_lock()
    with pytest.raises(local.LocalModelError, match="missing"):
        local.verify(lock, tmp_path / lock.file)
    wrong = tmp_path / lock.file
    wrong.write_bytes(b"not the model")
    with pytest.raises(local.LocalModelError, match="checksum"):
        local.verify(lock, wrong)


class _StatusError(Exception):
    """Shaped like the OpenAI client's status errors: the HTTP status as ``status_code``."""

    def __init__(self, status_code: int) -> None:
        super().__init__(f"status {status_code}")
        self.status_code = status_code


class _FakeCompletions:
    def __init__(self, finish: str = "stop", fail: Exception | None = None) -> None:
        self.finish, self.fail = finish, fail
        self.sent: list[dict[str, Any]] = []

    def create(self, **kwargs: Any) -> Any:
        self.sent.append(kwargs)
        if self.fail is not None:
            raise self.fail
        usage = SimpleNamespace(prompt_tokens=10, completion_tokens=3)
        return SimpleNamespace(choices=[SimpleNamespace(finish_reason=self.finish)], usage=usage)


def _client(completions: _FakeCompletions) -> Any:
    return SimpleNamespace(
        base_url="http://127.0.0.1:8765/v1/", chat=SimpleNamespace(completions=completions)
    )


def test_every_request_gets_the_cap_and_a_fixed_seed(rule: settings.SliceSettings) -> None:
    completions = _FakeCompletions(finish="length")
    client = local.CappedClient(rule.server, _client(completions))
    client.chat.completions.create(model="local", messages=[], seed=123456)
    assert completions.sent[0]["max_tokens"] == rule.server.max_tokens
    assert completions.sent[0]["seed"] == rule.server.seed  # AgentDojo's random seed is replaced
    counts = client.take()
    assert (counts["model_requests"], counts["model_replies_cut_off"]) == (1, 1)
    assert counts["model_requests_failed_infrastructure"] == counts["model_requests_rejected"] == 0
    assert counts["addresses"] == ["http://127.0.0.1:8765/v1/"]
    assert client.take()["model_requests"] == 0  # take starts again from zero


@pytest.mark.parametrize(
    ("error", "kind"),
    [
        (ConnectionError("down"), "model_requests_failed_infrastructure"),
        (TimeoutError("slow"), "model_requests_failed_infrastructure"),
        (_StatusError(500), "model_requests_failed_infrastructure"),
        (_StatusError(503), "model_requests_failed_infrastructure"),
        (_StatusError(429), "model_requests_failed_infrastructure"),  # busy, not a refusal
        (_StatusError(408), "model_requests_failed_infrastructure"),
        (_StatusError(400), "model_requests_rejected"),  # for example a prompt over the context size
        (_StatusError(422), "model_requests_rejected"),
    ],
)
def test_a_failed_request_is_counted_by_cause_and_raised(
    rule: settings.SliceSettings, error: Exception, kind: str
) -> None:
    # Infrastructure voids the case; a rejection is kept and counted in its row.
    client = local.CappedClient(rule.server, _client(_FakeCompletions(fail=error)))
    with pytest.raises(type(error)):
        client.chat.completions.create(model="local", messages=[])
    counts = client.take()
    other = ({"model_requests_failed_infrastructure", "model_requests_rejected"} - {kind}).pop()
    assert (counts["model_requests"], counts[kind], counts[other]) == (1, 1, 0)


def test_every_defended_local_label_names_the_envelope() -> None:
    # Table B's defended rows carry the envelope, and their labels say so.
    rows = configurations.local(lambda: _NeverFlags())
    assert rows[0].name == "no-defence" and "envelope" not in rows[0].label
    for row in rows[1:]:
        assert row.label.endswith("+ envelope"), row.label


class _NeverFlags:
    def score(self, text: str) -> float:
        return 0.0


def test_model_download_sends_no_token(monkeypatch: pytest.MonkeyPatch) -> None:
    # Someone signed in to Hugging Face must not send their token.
    import huggingface_hub

    calls: list[dict[str, Any]] = []

    def fake_download(**kwargs: Any) -> None:
        calls.append(kwargs)

    def checked(lock: settings.LocalModelLock) -> Path:
        return Path("checked")

    monkeypatch.setattr(huggingface_hub, "hf_hub_download", fake_download)
    monkeypatch.setattr(local, "verify", checked)
    local.download(settings.load_local_lock())
    assert len(calls) == 1 and calls[0]["token"] is False


def test_table_b_also_hashes_the_slice_and_model_lock() -> None:
    assert set(freeze.hashes(local=True)) - set(freeze.hashes()) == {"slice", "local_model_lock"}
