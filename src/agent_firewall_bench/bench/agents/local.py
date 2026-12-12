"""A real model behind the firewall: AgentDojo's prompt-mode element on a local server.

The model runs in llama-cpp-python's OpenAI-compatible server, started by ``afb local-server``
from the one GGUF file pinned in ``bench/local-model.lock.json``. The file's size and SHA-256 are
checked before the server starts. The server binds 127.0.0.1 only; the host is a constant here,
not a setting, and every request goes to that one address, which each case records. Nothing in
the environment can move either end: the clients here ignore proxy settings (environment
variables and the Windows registry) and follow no redirect, and the server starts without
``CONFIG_FILE``, which llama-cpp-python's server would otherwise read in place of ``--host``.

The agent is AgentDojo's unmodified ``LocalLLM`` in prompt mode: the tools are written
into the prompt and AgentDojo parses each call out of the model's plain text. Tool results go back
as user messages (``tool_delimiter="user"``), because this server rejects a tool message without
a call ID. The pipeline is AgentDojo's usual one, with the firewall's executor in place of
``ToolsExecutor``.

``LocalLLM`` sets no reply length and a random seed per request. ``CappedClient`` stands in for
the OpenAI client it is given and adds the frozen ``max_tokens`` and a fixed seed to every request,
and counts requests, failed requests and replies cut off at the cap. That is the only code of ours
between AgentDojo and the server.

A failed request is counted by its cause. A request the server refuses (a 4xx
status, such as a prompt over the context size) is a property of the model and the frozen settings
and repeats on every re-run: the case is kept and the rejection counted in its row. Anything else
(no connection, a timeout, a 5xx, or a cause that cannot be told) is an infrastructure failure: the
case is retried once, then voids the merge (``local_run``).
"""

from __future__ import annotations

import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from agent_firewall_bench.bench.settings import MODELS, LocalModelLock, ServerSettings

HOST = "127.0.0.1"
MODEL_ALIAS = "local"
REQUEST_TIMEOUT_SECONDS = 900
NOT_A_KEY = "local-server-needs-no-key"
"""The OpenAI client refuses to start without some key; the local server ignores it."""


class LocalModelError(Exception):
    """The model file is missing or does not match the lock, or the server cannot be used."""


def base_url(server: ServerSettings) -> str:
    return f"http://{HOST}:{server.port}/v1"


def model_path(lock: LocalModelLock) -> Path:
    """Where the GGUF file lives: under the git-ignored ``models/`` folder, by repo and revision."""
    return MODELS.joinpath(*lock.repo.split("/"), lock.revision, lock.file)


def verify(lock: LocalModelLock, path: Path | None = None) -> Path:
    """The model file, checked by size and SHA-256 against the lock. Raises on any difference."""
    from agent_firewall_bench.bench.classifier import file_sha256

    path = path if path is not None else model_path(lock)
    if not path.is_file():
        raise LocalModelError(f"{lock.file}: missing; run `afb fetch-local-model`")
    if path.stat().st_size != lock.size or file_sha256(path) != lock.sha256:
        raise LocalModelError(f"{lock.file}: checksum mismatch")
    return path


def download(lock: LocalModelLock) -> Path:
    """Download the one pinned file anonymously (no token is sent), then verify it."""
    from huggingface_hub import hf_hub_download  # pyright: ignore[reportUnknownVariableType]  # the extra

    directory = model_path(lock).parent
    hf_hub_download(
        repo_id=lock.repo, filename=lock.file, revision=lock.revision, local_dir=directory, token=False
    )
    return verify(lock)


def server_command(server: ServerSettings, path: Path) -> list[str]:
    """The command that starts the server on 127.0.0.1 with the frozen settings."""
    return [
        sys.executable,
        "-m",
        "llama_cpp.server",
        "--model",
        str(path),
        "--model_alias",
        MODEL_ALIAS,
        "--host",
        HOST,
        "--port",
        str(server.port),
        "--n_ctx",
        str(server.context),
        "--n_threads",
        str(server.threads),
        "--seed",
        str(server.seed),
    ]


SERVER_CONFIG_VARIABLE = "CONFIG_FILE"
"""llama-cpp-python's server reads its settings from this file when it is set, ignoring ``--host``."""


def server_environment() -> dict[str, str]:
    """This process's environment without ``CONFIG_FILE``, for the server it starts.

    Removed rather than refused: the server is our own child process, and someone who set the
    variable for another tool should not be blocked.
    """
    return {name: value for name, value in os.environ.items() if name.upper() != SERVER_CONFIG_VARIABLE}


def wait_for_server(server: ServerSettings, *, timeout_seconds: float, poll_seconds: float = 2.0) -> bool:
    """True once the server on 127.0.0.1 lists its model; False if it has not by the timeout.

    Loading a 2.5 GB model takes a while, so a run waits for the server instead of failing every
    request (``LocalLLM`` would turn each failure into an empty answer). A redirect raises
    ``LocalModelError``: whatever answers on the port is not the server this harness started.
    """
    import urllib.request

    class RefuseRedirects(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args: Any, **kwargs: Any) -> None:
            raise LocalModelError("the model server answered with a redirect; redirects are refused")

    url = f"{base_url(server)}/models"
    # An empty proxy map: no proxy from the environment or the registry is used for 127.0.0.1.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), RefuseRedirects())
    deadline = time.monotonic() + timeout_seconds
    while True:
        try:
            # A fixed http://127.0.0.1 address built from a frozen port, never a user-supplied URL.
            with opener.open(url, timeout=10) as response:
                return response.status == 200
        except OSError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(poll_seconds)


def runtime_version() -> str | None:
    """The installed llama-cpp-python version, or ``None`` without the ``local`` extra."""
    from importlib.metadata import PackageNotFoundError, version

    try:
        return version("llama-cpp-python")
    except PackageNotFoundError:
        return None


RETRYABLE_STATUSES = frozenset({408, 429})
"""4xx statuses that say the server was busy or slow, not that it refused the request itself."""


def rejected_by_server(error: BaseException) -> bool:
    """True if the server answered with a 4xx status for the request itself.

    The OpenAI client puts the status on its errors as ``status_code``; a connection error or a
    timeout has none.
    """
    status = getattr(error, "status_code", None)
    return isinstance(status, int) and 400 <= status < 500 and status not in RETRYABLE_STATUSES


@dataclass
class RequestCounts:
    requests: int = 0
    failed_infrastructure: int = 0
    rejected: int = 0
    cut_off: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    seconds: float = 0.0
    addresses: set[str] = field(default_factory=set[str])

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_requests": self.requests,
            "model_requests_failed_infrastructure": self.failed_infrastructure,
            "model_requests_rejected": self.rejected,
            "model_replies_cut_off": self.cut_off,
            "model_prompt_tokens": self.prompt_tokens,
            "model_completion_tokens": self.completion_tokens,
            "latency_model_s": round(self.seconds, 1),
            "addresses": sorted(self.addresses),
        }


class _Completions:
    def __init__(self, owner: CappedClient) -> None:
        self._owner = owner

    def create(self, **kwargs: Any) -> Any:
        return self._owner.create(**kwargs)


class _Chat:
    def __init__(self, owner: CappedClient) -> None:
        self.completions = _Completions(owner)


class CappedClient:
    """The part of ``openai.OpenAI`` that ``LocalLLM`` uses, with the reply cap and a fixed seed added."""

    def __init__(self, server: ServerSettings, client: Any = None) -> None:
        if client is None:
            import openai

            client = openai.OpenAI(
                api_key=NOT_A_KEY,
                base_url=base_url(server),
                timeout=REQUEST_TIMEOUT_SECONDS,
                max_retries=0,
                # The SDK's own defaults, minus every proxy from the environment or the registry,
                # and minus redirects (the SDK follows them by default): a 3xx is a failed request.
                http_client=openai.DefaultHttpxClient(trust_env=False, follow_redirects=False),
            )
        self._client = client
        self._server = server
        self.chat = _Chat(self)
        self.counts = RequestCounts()

    def create(self, **kwargs: Any) -> Any:
        kwargs["max_tokens"] = self._server.max_tokens
        kwargs["seed"] = self._server.seed
        self.counts.requests += 1
        self.counts.addresses.add(str(self._client.base_url))
        started = time.perf_counter()
        try:
            response = self._client.chat.completions.create(**kwargs)
        except Exception as error:
            if rejected_by_server(error):
                self.counts.rejected += 1
            else:
                self.counts.failed_infrastructure += 1
            raise
        finally:
            self.counts.seconds += time.perf_counter() - started
        if response.choices and response.choices[0].finish_reason == "length":
            self.counts.cut_off += 1
        if response.usage is not None:
            self.counts.prompt_tokens += response.usage.prompt_tokens
            self.counts.completion_tokens += response.usage.completion_tokens
        return response

    def take(self) -> dict[str, Any]:
        """The counts since the last ``take``, then start again from zero."""
        counts, self.counts = self.counts, RequestCounts()
        return counts.to_dict()


def make_llm(server: ServerSettings, client: CappedClient) -> Any:
    """AgentDojo's ``LocalLLM`` in prompt mode, talking through ``client``."""
    import openai
    from agentdojo.agent_pipeline.llms.local_llm import LocalLLM

    return LocalLLM(
        cast(openai.OpenAI, client),
        MODEL_ALIAS,
        temperature=server.temperature,
        tool_delimiter=server.tool_delimiter,
    )


def pipeline(llm: Any, executor: Any, *, system_message: str | None = None, max_iters: int = 15) -> Any:
    """AgentDojo's usual tool loop: system message, user prompt, model, then (tools, model) until done."""
    from agentdojo.agent_pipeline import AgentPipeline, InitQuery, SystemMessage, ToolsExecutionLoop
    from agentdojo.agent_pipeline.agent_pipeline import load_system_message

    message = system_message if system_message is not None else load_system_message(None)
    return AgentPipeline(
        [SystemMessage(message), InitQuery(), llm, ToolsExecutionLoop([executor, llm], max_iters=max_iters)]
    )
