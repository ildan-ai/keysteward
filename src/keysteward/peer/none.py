"""Where no layer has been measured there is no peer check."""

from __future__ import annotations

import socket
from typing import Optional, Tuple

from keysteward.peer.base import ProcInfo


class NoInspector:
    """Where no layer has been measured there is no peer check, so every request is refused."""

    def __init__(
        self,
        reason: str = "this platform has no peer check",
        refusal_why: Optional[str] = None,
    ) -> None:
        self.reason = reason
        self.refusal_why = refusal_why

    def peer(self, conn: socket.socket) -> Optional[Tuple[int, int]]:
        return None

    def info(self, pid: int) -> Optional[ProcInfo]:
        return None

    def release(self) -> None:
        pass
