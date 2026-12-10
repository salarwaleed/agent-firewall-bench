"""REQ 26: tests never reach the network."""

from __future__ import annotations

import os
import socket

import pytest
from pytest_socket import SocketBlockedError, SocketConnectBlockedError

# TEST-NET-1 (RFC 5737): reserved for documentation, never routed.
UNROUTABLE = ("192.0.2.1", 80)


def test_socket_use_raises() -> None:
    with pytest.raises(SocketBlockedError):
        socket.socket(socket.AF_INET, socket.SOCK_STREAM)


def test_api_keys_unset() -> None:
    assert [name for name in os.environ if name.upper().endswith("_API_KEY")] == []


@pytest.mark.local_model
def test_local_model_marker_allows_loopback_only() -> None:
    with (
        pytest.raises(SocketConnectBlockedError),
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock,
    ):
        sock.connect(UNROUTABLE)
