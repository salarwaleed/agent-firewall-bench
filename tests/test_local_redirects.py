"""The local model's clients follow no redirect, so no request to the model leaves 127.0.0.1.

Two small HTTP servers on 127.0.0.1 stand in for the model server: the first answers every request
with a redirect to the second, which answers like the model server. A client that followed the
redirect would get a good answer from an address the run never chose.

Each handler reads the whole request body before it answers. A server that closes the connection
with unread bytes waiting resets it, and a client that has not yet read the reply then sees only
"Connection error." instead of the 307: that made the client test fail now and then under load.
The slow-client test makes that order certain with events instead of sleeps.
"""

from __future__ import annotations

import json
import select
import socket
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agent_firewall_bench.bench import settings
from agent_firewall_bench.bench.agents import local

pytestmark = pytest.mark.local_model

COMPLETION = {
    "id": "x",
    "object": "chat.completion",
    "created": 0,
    "model": local.MODEL_ALIAS,
    "choices": [{"index": 0, "message": {"role": "assistant", "content": "hi"}, "finish_reason": "stop"}],
}


WAIT_SECONDS = 5


class _Server(ThreadingHTTPServer):
    """A test server that records each body it read and can hold a request until its body is sent."""

    def __init__(self, handler: type[BaseHTTPRequestHandler]) -> None:
        super().__init__((local.HOST, 0), handler)
        self.slow = False  # set by a test: wait for the body to be sent after the headers
        self.headers_read = threading.Event()
        self.body_sent = threading.Event()
        self.closed = threading.Event()
        self.bodies: list[bytes] = []

    def shutdown_request(self, request: socket.socket) -> None:  # type: ignore[override]
        super().shutdown_request(request)
        self.closed.set()


def _read_body(handler: BaseHTTPRequestHandler) -> None:
    """Read the whole request body before the handler answers, and record it on the server."""
    server = handler.server
    assert isinstance(server, _Server)
    if server.slow:
        server.headers_read.set()
        assert server.body_sent.wait(WAIT_SECONDS)
        # The body has reached this socket, unread, before the handler goes on.
        assert select.select([handler.connection], [], [], WAIT_SECONDS)[0]
    server.bodies.append(handler.rfile.read(int(handler.headers.get("Content-Length") or 0)))


def _serve(handler: type[BaseHTTPRequestHandler]) -> _Server:
    server = _Server(handler)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return server


@dataclass(frozen=True)
class Servers:
    first: _Server  # redirects every request to ``elsewhere``
    elsewhere: _Server  # answers like the model server
    settings: settings.ServerSettings  # the run's server settings, pointed at ``first``


@pytest.fixture
def servers() -> Iterator[Servers]:
    """A redirecting server and the server it points to, both on 127.0.0.1."""

    class Answers(BaseHTTPRequestHandler):
        def _answer(self) -> None:
            _read_body(self)
            body = json.dumps(COMPLETION if self.command == "POST" else {"data": []}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = _answer  # the names http.server calls

        def log_message(self, format: str, *args: object) -> None:
            return None

    elsewhere = _serve(Answers)

    class Redirects(BaseHTTPRequestHandler):
        def _redirect(self) -> None:
            _read_body(self)
            self.send_response(307)  # 307 keeps the method and body, so a POST would follow too
            self.send_header("Location", f"http://{local.HOST}:{elsewhere.server_port}{self.path}")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST = _redirect

        def log_message(self, format: str, *args: object) -> None:
            return None

    first = _serve(Redirects)
    try:
        yield Servers(
            first, elsewhere, settings.load_slice().server.model_copy(update={"port": first.server_port})
        )
    finally:
        for server in (first, elsewhere):
            server.shutdown()
            server.server_close()


@pytest.fixture
def redirecting(servers: Servers) -> settings.ServerSettings:
    """Server settings whose port redirects every request to a second server that answers well."""
    return servers.settings


def _status_line(conn: socket.socket) -> bytes:
    """The reply's first line, however the bytes arrive; the socket's timeout is the deadline."""
    data = b""
    while b"\r\n" not in data:
        chunk = conn.recv(1024)
        if not chunk:
            break
        data += chunk
    return data.split(b"\r\n", 1)[0]


def test_the_server_wait_refuses_a_redirect(redirecting: settings.ServerSettings) -> None:
    with pytest.raises(local.LocalModelError, match="redirect"):
        local.wait_for_server(redirecting, timeout_seconds=1, poll_seconds=0.1)


def test_the_model_client_refuses_a_redirect(redirecting: settings.ServerSettings) -> None:
    client = local.CappedClient(redirecting)
    with pytest.raises(Exception, match="307"):
        client.create(model=local.MODEL_ALIAS, messages=[{"role": "user", "content": "hi"}])
    counts = client.counts.to_dict()
    assert counts["model_requests"] == 1 and counts["model_requests_failed_infrastructure"] == 1


@pytest.mark.parametrize(
    ("which", "status"), [("first", b" 307 Temporary Redirect"), ("elsewhere", b" 200 OK")]
)
def test_a_slow_client_gets_each_reply(servers: Servers, which: str, status: bytes) -> None:
    # The body is sent only after the handler has read the headers, and has reached the server
    # before the handler answers; the client reads only after the server has closed the connection.
    # A handler that left the body unread would close with bytes waiting, and that resets the
    # connection, so the client would lose the reply.
    server: _Server = getattr(servers, which)
    server.slow = True
    body = b'{"model": "m"}'
    with socket.create_connection((local.HOST, server.server_port), timeout=WAIT_SECONDS) as conn:
        conn.sendall(
            b"POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % len(body)
        )
        assert server.headers_read.wait(WAIT_SECONDS)
        conn.sendall(body)
        server.body_sent.set()
        assert server.closed.wait(WAIT_SECONDS)
        assert _status_line(conn).endswith(status)
    assert server.bodies == [body]
