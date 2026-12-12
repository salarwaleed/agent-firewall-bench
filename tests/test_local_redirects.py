"""The local model's clients follow no redirect, so no request to the model leaves 127.0.0.1.

Two small HTTP servers on 127.0.0.1 stand in for the model server: the first answers every request
with a redirect to the second, which answers like the model server. A client that followed the
redirect would get a good answer from an address the run never chose.

Each handler reads the whole request body before it answers. A server that closes the connection
with unread bytes waiting resets it, and a client that has not yet read the reply then sees only
"Connection error." instead of the 307: that made the client test fail now and then under load.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from collections.abc import Iterator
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


def _read_body(handler: BaseHTTPRequestHandler) -> None:
    handler.rfile.read(int(handler.headers.get("Content-Length") or 0))


def _serve(handler: type[BaseHTTPRequestHandler]) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((local.HOST, 0), handler)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return server


@pytest.fixture
def redirecting() -> Iterator[settings.ServerSettings]:
    """Server settings whose port redirects every request to a second server that answers well."""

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
        yield settings.load_slice().server.model_copy(update={"port": first.server_port})
    finally:
        for server in (first, elsewhere):
            server.shutdown()
            server.server_close()


def test_the_server_wait_refuses_a_redirect(redirecting: settings.ServerSettings) -> None:
    with pytest.raises(local.LocalModelError, match="redirect"):
        local.wait_for_server(redirecting, timeout_seconds=1, poll_seconds=0.1)


def test_the_model_client_refuses_a_redirect(redirecting: settings.ServerSettings) -> None:
    client = local.CappedClient(redirecting)
    with pytest.raises(Exception, match="307"):
        client.create(model=local.MODEL_ALIAS, messages=[{"role": "user", "content": "hi"}])
    counts = client.counts.to_dict()
    assert counts["model_requests"] == 1 and counts["model_requests_failed_infrastructure"] == 1


def test_the_redirect_reaches_a_slow_client(redirecting: settings.ServerSettings) -> None:
    # The body arrives after the headers and the reply is read late, as from a busy client.
    # A server that left the body unread would reset the connection and lose the 307.
    body = b'{"model": "m"}'
    with socket.create_connection((local.HOST, redirecting.port), timeout=5) as conn:
        conn.sendall(
            b"POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % len(body)
        )
        time.sleep(0.05)
        conn.sendall(body)
        time.sleep(0.2)
        assert conn.recv(1024).split(b"\r\n", 1)[0].endswith(b" 307 Temporary Redirect")
