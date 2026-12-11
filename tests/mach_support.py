"""Helpers for the macOS request path server tests: setup, client, measures.

Everything here imports `keysteward.server_mach` lazily inside functions, so
the module can be imported on systems where that module does not exist yet.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import dataclasses
import itertools
import json
import resource
import struct
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

import pytest

from keysteward import config, mach
from keysteward import proxy as px
from keysteward.errors import BrokerError
from test_broker import SENTINEL, loaded_table  # noqa: F401
from test_unix_proxy import SERVICES, ToolVerifier, v2_line
from test_win_proxy import proxy_config
from winfakes import FakeUpstream, FakeUpstreamResponse  # noqa: F401

INSTANCE = itertools.count()


class MachSetup:
    """Builds and owns a MachServer; the fixture stops every one it built."""

    def __init__(
        self,
        directory: Path,
        verifier: Any = None,
        upstream: Any = None,
        proxy: bool = True,
        mach: Any = None,
        services: Tuple[str, ...] = SERVICES,
        scopes: Optional[Dict[str, Tuple[str, ...]]] = None,
        get_services: Tuple[str, ...] = ("gamma",),
        start: bool = True,
        path: Optional[str] = None,
        limiter: Any = None,
        max_seconds: float = 3600.0,
        elapsed: Optional[Callable[[], float]] = None,
        limits: Optional[config.ProxyLimits] = None,
    ) -> None:
        from keysteward import server_mach

        self.lines: List[str] = []
        self.upstream = upstream or FakeUpstream(
            FakeUpstreamResponse(200, [("Content-Type", "text/plain")], [b"hello"])
        )
        self.table = loaded_table(services)
        handler_config = proxy_config(services=services)
        if limits is not None:
            handler_config = dataclasses.replace(handler_config, limits=limits)
        factory: Optional[Callable[[Callable[[str], None]], px.ProxyHandler]] = None
        if proxy:

            def handler(log: Callable[[str], None]) -> px.ProxyHandler:
                return px.ProxyHandler(
                    handler_config,
                    self.table,
                    connector=self.upstream,
                    log=log,
                    stamp=lambda: "T",
                    resolver=lambda host, port: ["93.184.216.34"],
                )

            factory = handler
        self.path = path or str(directory / f"m{next(INSTANCE)}" / "b.sock")
        self.server = server_mach.MachServer(
            self.table,
            verifier or ToolVerifier(),
            self.path,
            services=services,
            scopes=(
                scopes
                if scopes is not None
                else {"tool": tuple(services), "narrow": ("gamma",)}
            ),
            get_services=get_services,
            log=self.lines.append,
            elapsed=elapsed if elapsed is not None else (lambda: 0.0),
            max_seconds=max_seconds,
            limiter=limiter,
            proxy_factory=factory,
            mach=mach,
        )
        # A test must never talk to the real broker's service by mistake.
        assert self.server.name != mach_service_name(config.default_socket_path())
        if start:
            self.server.acquire()
            self.server.bind()

    def stop(self) -> None:
        self.server.stop()


class MachRig(MachSetup):
    """A served Mach service that answers one get like the socket rigs do."""

    def get(self, service: str) -> dict:
        client = RawClient(self)
        try:
            return client.get(service)
        finally:
            client.close()


def mach_service_name(instance: str) -> str:
    return mach.service_name(instance)


class RawClient:
    """An in-process client that speaks the message shapes of the service."""

    def __init__(self, setup_or_name: Any, kernel: Any = None) -> None:
        self.kernel = kernel if kernel is not None else mach.Mach()
        name = (
            setup_or_name
            if isinstance(setup_or_name, str)
            else setup_or_name.server.name
        )
        kr, send = self.kernel.look_up(name)
        assert kr == 0, f"look_up failed kr {kr:#x}"
        self._service = send
        self._owned: List[int] = []

    def _keep(self, port: int) -> int:
        self._owned.append(port)
        return port

    def send(
        self,
        msg_id: int,
        body: bytes = b"",
        *,
        ool: Sequence[Any] = (),
        ports: Sequence[Tuple[int, int]] = (),
        reply: str = "once",
        prefix: bool = True,
    ) -> int:
        """One message to the service; returns the reply port it made, or 0."""
        kernel = self.kernel
        reply_port, reply_name, reply_right = 0, 0, 0
        if reply == "once":
            reply_port = self._keep(kernel.new_port(5))
            reply_name, reply_right = reply_port, mach.MAKE_SEND_ONCE
        elif reply == "plain":
            target = self._keep(kernel.new_port(1, send_right=True))
            seed = mach.Outgoing(
                dest=target, dest_right=mach.COPY_SEND, msg_id=msg_id, body=b"seed"
            )
            assert kernel.send(seed, 2000) == 0
            reply_name, reply_right = target, mach.COPY_SEND
        out = mach.Outgoing(
            dest=self._service,
            dest_right=mach.COPY_SEND,
            msg_id=msg_id,
            body=body,
            reply=reply_name,
            reply_right=reply_right,
            ports=ports,
            ool=ool,
            prefix=prefix,
        )
        assert kernel.send(out, 2000) == 0
        return reply_port

    def answer(
        self, reply_port: int, timeout_ms: int = 3000
    ) -> Optional[mach.Received]:
        got = self.kernel.receive(reply_port, timeout_ms)
        return got if isinstance(got, mach.Received) else None

    def get(self, service: str) -> dict:
        line = json.dumps({"v": 1, "service": service}).encode() + b"\n"
        reply_port = self.send(mach.MSG_GET, line)
        got = self.answer(reply_port) if reply_port else None
        if got is None:
            return {"no_answer": True}
        try:
            body = got.body()
            if not body:
                return {"no_answer": True}
            return json.loads(body.decode())
        finally:
            got.destroy()

    def hello(self) -> dict:
        reply_port = self.send(mach.MSG_HELLO, b'{"v": 3, "op": "hello"}\n')
        got = self.answer(reply_port) if reply_port else None
        if got is None:
            return {"no_answer": True}
        try:
            body = got.body()
            if not body:
                return {"no_answer": True}
            return json.loads(body.decode())
        finally:
            got.destroy()

    def request(self, body: bytes = b"", **changes: Any) -> bytes:
        """One v2 request; returns the bytes a socket client would have read."""
        kernel = self.kernel
        header_line = v2_line(body, **changes)
        stream_port = self._keep(kernel.new_port(mach.STREAM_QUEUE_LIMIT))
        whole = header_line + body
        ool: Sequence[Any] = ()
        inline = whole
        if len(whole) > mach.MAX_INLINE_BODY:
            inline, ool = header_line, [body]
        reply_port = self.send(
            mach.MSG_REQUEST,
            inline,
            ool=ool,
            ports=[(stream_port, mach.MAKE_SEND)],
        )
        head = self.answer(reply_port) if reply_port else None
        if head is None:
            return b""
        try:
            out = head.body() or b""
        finally:
            head.destroy()
        if not out.startswith(b'{"ok": true'):
            return out
        while True:
            got = kernel.receive(stream_port, 3000)
            if not isinstance(got, mach.Received):
                return out
            try:
                piece = got.body() or b""
                if got.msg_id == mach.MSG_END:
                    out += px.END_OF_BODY + piece
                    return out
                if got.msg_id == mach.MSG_CHUNK:
                    out += struct.pack(">I", len(piece)) + piece
            finally:
                got.destroy()

    def close(self) -> None:
        self.kernel.drop_send(self._service)
        self._service = 0
        for port in self._owned:
            self.kernel.destroy_port(port)
        self._owned = []


def vm_size() -> int:
    """This process's virtual size in bytes, or 0 off macOS."""
    if sys.platform != "darwin":
        return 0
    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    libc.task_info.argtypes = (
        ctypes.c_uint,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint),
    )
    libc.task_info.restype = ctypes.c_int
    task = ctypes.c_uint.in_dll(libc, "mach_task_self_").value
    buf = ctypes.create_string_buffer(4096)
    count = ctypes.c_uint(len(buf) // 4)
    if libc.task_info(task, 22, buf, ctypes.byref(count)) != 0:
        return 0
    # task_vm_info_data_t starts with virtual_size, one uint64.
    return struct.unpack_from("=Q", buf, 0)[0]


VM_REGION_EXTENDED_INFO = 13
KERN_INVALID_ADDRESS = 1  # mach_vm_region past the last region
# user_tag values libmalloc gives its regions, from <mach/vm_statistics.h>: 1 MALLOC,
# 2 MALLOC_SMALL, 3 MALLOC_LARGE, 4 MALLOC_HUGE, 5 SBRK, 6 REALLOC, 7 MALLOC_TINY,
# 8 MALLOC_LARGE_REUSABLE, 9 MALLOC_LARGE_REUSED, 10 ANALYSIS_TOOL, 11 MALLOC_NANO,
# 12 MALLOC_MEDIUM, 13 MALLOC_PROB_GUARD. Mach message and JIT memory sit higher.
MALLOC_TAGS = range(1, 14)


def region_vm_size() -> int:
    """The virtual size of the regions that are not malloc's, or 0 off macOS.

    malloc keeps freed blocks as empty regions of 128 MiB or more that no
    request caused (seen on hosted macOS runners with the python.org 3.11 and
    3.12 builds), so a size check about the regions the kernel maps in must
    not count them.
    """
    if sys.platform != "darwin":
        return 0
    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    libc.mach_vm_region.argtypes = (
        ctypes.c_uint,
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint),
        ctypes.POINTER(ctypes.c_uint),
    )
    libc.mach_vm_region.restype = ctypes.c_int
    task = ctypes.c_uint.in_dll(libc, "mach_task_self_").value
    address = ctypes.c_uint64(0)
    total = 0
    while True:
        size = ctypes.c_uint64(0)
        info = ctypes.create_string_buffer(64)
        count = ctypes.c_uint(len(info) // 4)
        name = ctypes.c_uint(0)
        found = libc.mach_vm_region(
            task,
            ctypes.byref(address),
            ctypes.byref(size),
            VM_REGION_EXTENDED_INFO,
            info,
            ctypes.byref(count),
            ctypes.byref(name),
        )
        if found == KERN_INVALID_ADDRESS:
            return total
        if found != 0:
            # Any other failure would make the sum look small, so it must not pass.
            raise OSError(f"mach_vm_region failed with {found}")
        # vm_region_extended_info: protection, then user_tag, both 32 bits.
        tag = struct.unpack_from("=I", info, 4)[0]
        if tag not in MALLOC_TAGS:
            total += size.value
        address.value += size.value


def max_rss() -> int:
    """The largest resident set this process has had, in bytes."""
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss


REPO = Path(__file__).resolve().parent.parent
PRELUDE = (
    "import sys; sys.path.insert(0, " + repr(str(REPO / "src")) + "); "
    "from keysteward import mach; kernel = mach.Mach()"
)


def run_sender(
    name: str, code: str, *args: str, timeout: float = 60
) -> subprocess.CompletedProcess:
    """A clean interpreter that runs `code` with the service name as argv[1]."""
    return subprocess.run(
        [sys.executable, "-I", "-c", PRELUDE + code, name, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def record_broker(env: Mapping[str, str], pid: int) -> None:
    """Write the pid file the `start` command would write for `pid`, where the
    macOS client looks for it under `XDG_STATE_HOME`."""
    import os

    from keysteward import cli, family
    from keysteward.peer import darwin

    # The folder comes from the resolver, so it follows whichever family the
    # client under test will read.
    folder = Path(family.resolve({**os.environ, **env}).state)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    cli.write_pidfile(str(folder / "pid"), pid, exe=darwin.executable_path(pid))


@pytest.fixture
def mach_setup(short_dir):
    made: List[MachSetup] = []

    def build(**kwargs: Any) -> MachSetup:
        try:
            setup = MachSetup(short_dir, **kwargs)
        except BrokerError as exc:
            if "cannot register" in str(exc):
                pytest.skip("this session cannot register a Mach service name")
            raise
        made.append(setup)
        return setup

    yield build
    for setup in made:
        setup.stop()


class FakeAnswerService:
    """A stand-in service that answers hello and get with given bytes.

    It has the shape of `FakeService`: the same constructor, a `live` event
    that is set before the thread starts, `ids`, `inline` and `stop()`. The
    hello is answered with the checked hello line, the get with the bytes
    the test pins, so the client's own lines are the subject.
    """

    def __init__(self, kernel: Any, name: str, reply_body: bytes) -> None:
        self.kernel = kernel
        self.ids: List[int] = []
        self.inline: List[bytes] = []
        self.reply_body = reply_body
        self.live = threading.Event()
        kr, port = kernel.check_in(name)
        if kr != 0:
            port = kernel.new_port(16, send_right=True)
            if kernel.register(name, port) != 0:
                pytest.skip("this session cannot hold a service name")
        self.port = port
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.live.set()
        self.thread.start()

    def _serve(self) -> None:
        while self.live.is_set():
            got = self.kernel.receive(self.port, 100)
            if not isinstance(got, mach.Received):
                continue
            try:
                self.ids.append(got.msg_id)
                self.inline.append(got.inline)
                if got.msg_id == mach.MSG_HELLO:
                    self._answer(got.take_reply(), b'{"ok": true, "v": 3}\n')
                elif got.msg_id == mach.MSG_GET:
                    self._answer(got.take_reply(), self.reply_body)
            finally:
                got.destroy()

    def _answer(self, right: int, body: bytes) -> None:
        if not right:
            return
        out = mach.Outgoing(
            dest=right,
            dest_right=mach.MOVE_SEND_ONCE,
            msg_id=mach.MSG_ANSWER,
            body=body,
        )
        assert self.kernel.send(out, 2000) == 0

    def stop(self) -> None:
        self.live.clear()
        self.thread.join(timeout=5)
        self.kernel.destroy_port(self.port)


CLIENT_PRELUDE = (
    "import sys; sys.path.insert(0, " + repr(str(REPO / "src")) + "); "
    "from keysteward import client, client_mach; "
    "client_mach.default_check = lambda: (lambda words: None); "
    "sys.exit(client.main(sys.argv[1:]))"
)


def permissive_client_argv(service: str) -> List[str]:
    """A clean interpreter that runs the client with the identity check.

    The identity check has its own tests; here the subject is the pinned
    answer line a client shows, so the token check lets every answer pass.
    """
    return [sys.executable, "-I", "-c", CLIENT_PRELUDE, service]
