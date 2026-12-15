"""The kernel's answer to "which user is on the other end of this socket?"."""

from __future__ import annotations

import socket
import struct
import sys
from typing import Protocol


class _SockOpt(Protocol):
    """``socket.socket`` and asyncio's ``TransportSocket`` both fit."""

    def getsockopt(self, level: int, opt: int, buflen: int, /) -> bytes: ...


def peer_uid(sock: _SockOpt) -> int:
    if sys.platform.startswith("linux"):
        # struct ucred {pid, uid, gid}
        buf = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        return int(struct.unpack("3i", buf)[1])
    if sys.platform == "darwin":
        # struct xucred {cr_version, cr_uid, ...} at level SOL_LOCAL (0)
        opt = getattr(socket, "LOCAL_PEERCRED", 1)
        buf = sock.getsockopt(0, opt, 76)
        return int(struct.unpack_from("I", buf, 4)[0])
    raise PermissionError(f"cannot identify the peer on {sys.platform}")
