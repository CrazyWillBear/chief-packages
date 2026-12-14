"""Who is on the other end of the broker socket."""

from __future__ import annotations

import os
import socket
import sys

import bw_peer
import pytest


def test_peer_uid_of_a_local_socket_is_ours() -> None:
    a, b = socket.socketpair(socket.AF_UNIX)
    with a, b:
        assert bw_peer.peer_uid(a) == os.getuid()


def test_unknown_platform_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    a, b = socket.socketpair(socket.AF_UNIX)
    with a, b:
        monkeypatch.setattr(sys, "platform", "win32")
        with pytest.raises(PermissionError):
            bw_peer.peer_uid(a)
