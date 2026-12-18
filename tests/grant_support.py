"""Process worlds and servers for the session-grant tests.

A world is a dict of fake processes, so the walks run on any host with no real
process. A verdict is built from it the way the peer check builds one: the
chain from the caller up to the matched program, and the matched process.
"""

from __future__ import annotations

import itertools
import os
from typing import Dict, Iterable, List, Optional, Tuple

from keysteward import proxy as px
from keysteward import server as kserver
from keysteward.grants import Grants
from keysteward.peer.base import PeerVerdict, ProcInfo
from test_broker import loaded_table
from test_win_proxy import proxy_config
from winfakes import FakeUpstream, FakeUpstreamResponse

OWN = os.getuid() if hasattr(os, "getuid") else 0
AGENT = "/opt/tools/claude/versions/2.1.0"
OTHER_AGENT = "/opt/opencode/bin/opencode"
TOOL = "/usr/local/bin/tool"
SHELL = "/bin/zsh"
SERVICES = ("alpha", "beta", "gamma")
SOCKET_FOLDER = itertools.count(1000)


def proc(
    pid: int,
    ppid: int,
    path: str,
    *,
    started: Tuple[int, int] = (1, 0),
    env: Iterable[str] = (),
    uid: int = OWN,
) -> ProcInfo:
    return ProcInfo(
        pid=pid,
        ppid=ppid,
        uid=uid,
        started=started,
        exec_path=path,
        argv=(path,),
        env_names=frozenset(env),
    )


class World:
    """Fake processes by pid, readable the way an inspector reads them."""

    def __init__(self, *procs: ProcInfo) -> None:
        self.table: Dict[int, ProcInfo] = {item.pid: item for item in procs}
        self.reads: List[int] = []

    def info(self, pid: int) -> Optional[ProcInfo]:
        self.reads.append(pid)
        return self.table.get(pid)

    def verdict(self, peer: int, matched: int, tool: str = "tool") -> PeerVerdict:
        chain: List[ProcInfo] = []
        pid = peer
        while True:
            item = self.table[pid]
            chain.append(item)
            if pid == matched:
                break
            pid = item.ppid
        return PeerVerdict(tool, peer, chain=tuple(chain), matched=self.table[matched])


def session_world(root: int = 100, shell: int = 101, tool: int = 102) -> World:
    """An agent program, a shell and a listed program, as one session."""
    return World(
        proc(root, 1, AGENT),
        proc(shell, root, SHELL),
        proc(tool, shell, TOOL),
    )


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def make_grants(world: World, lines: List[str], **changes: object) -> Grants:
    values: Dict[str, object] = dict(
        info=world.info,
        own_uid=OWN,
        log=lines.append,
        parts=1,
        stamp=lambda: "T",
    )
    values.update(changes)
    return Grants(**values)  # type: ignore[arg-type]


class WorldVerifier:
    """A verifier that answers from a world; `peer` and `matched` can change."""

    def __init__(self, world: World, peer: int, matched: int, tool: str = "tool"):
        self.world, self.peer, self.matched, self.tool = world, peer, matched, tool
        self.allow = True
        self.why: Optional[str] = None

    def verify(self, conn: object) -> PeerVerdict:
        if not self.allow:
            return PeerVerdict(None, 4242, self.why)
        return self.world.verdict(self.peer, self.matched, self.tool)


class GrantRig:
    """A server with proxied alpha and beta, hand-out gamma, and a grants table."""

    def __init__(
        self,
        directory,
        verifier,
        grants: Optional[Grants],
        *,
        upstream: Optional[FakeUpstream] = None,
        chunks: Iterable[bytes] = (b"hello",),
        elapsed=lambda: 0.0,
        scopes=None,
    ) -> None:
        self.lines: List[str] = []
        self.upstream = upstream or FakeUpstream(
            FakeUpstreamResponse(200, [("Content-Type", "text/plain")], list(chunks))
        )
        self.table = loaded_table(SERVICES)
        config = proxy_config(services=SERVICES)
        handler = lambda log: px.ProxyHandler(  # noqa: E731
            config,
            self.table,
            connector=self.upstream,
            log=log,
            stamp=lambda: "T",
            resolver=lambda host, port: ["93.184.216.34"],
        )
        self.path = str(directory / f"g{next(SOCKET_FOLDER)}" / "b.sock")
        self.server = kserver.Server(
            self.table,
            verifier,
            self.path,
            services=SERVICES,
            scopes=scopes or {"tool": SERVICES},
            get_services=("gamma",),
            log=self.lines.append,
            elapsed=elapsed,
            max_seconds=3600.0,
            proxy_factory=handler,
            grants=grants,
        )
        self.server.acquire()
        self.server.bind()

    def audits(self) -> List[str]:
        return [line for line in self.lines if line.startswith("audit ")]
