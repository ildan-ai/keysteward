"""A fake of the Win32 seam, so the Windows layer runs on any host.

Nothing here calls the operating system. A test sets the facts it needs and
reads back what the code under test did (a revert count, a closed pipe).
"""

from __future__ import annotations

import contextlib
import threading
import time
from typing import Callable, Dict, FrozenSet, Iterator, List, Optional, Sequence, Tuple

from keysteward.winapi import (
    SID_ADMINISTRATORS,
    SID_SYSTEM,
    PipeConnection,
    ProcessFacts,
    SignerFacts,
    TokenFacts,
)

# A stand-in key value for tests; no real key is ever used.
SENTINEL = "win-sentinel-0xD4E5F6"
USER_SID = "S-1-5-21-111-222-333-1001"
OTHER_SID = "S-1-5-21-111-222-333-1002"
USERS_SID = "S-1-5-32-545"
EVERYONE_SID = "S-1-1-0"


class FakePipeConnection:
    """One pipe client: scripted input, recorded output, counted impersonation."""

    def __init__(self, pid: int = 4242, incoming: bytes = b"") -> None:
        self.pid = pid
        self._incoming = bytearray(incoming)
        self.written = bytearray()
        self.impersonating = False
        self.impersonations = 0
        self.reverts = 0
        self.impersonate_error: Optional[OSError] = None
        self.write_error: Optional[BaseException] = None
        self.closed = False
        self.reads = 0
        # Seconds of simulated delay per read, to model a slow sender.
        self.read_delay: Optional[Callable[[int], None]] = None

    def supply(self, data: bytes) -> None:
        self._incoming += data

    def read(self, size: int, timeout: float) -> bytes:
        self.reads += 1
        if self.read_delay is not None:
            self.read_delay(self.reads)
        chunk = bytes(self._incoming[:size])
        del self._incoming[:size]
        return chunk

    def write(self, data: bytes, timeout: float) -> None:
        if self.write_error is not None:
            raise self.write_error
        self.written += data

    def client_pid(self) -> int:
        return self.pid

    def impersonate(self) -> None:
        if self.impersonate_error is not None:
            raise self.impersonate_error
        self.impersonating = True
        self.impersonations += 1

    def revert(self) -> None:
        self.impersonating = False
        self.reverts += 1

    def close(self) -> None:
        self.closed = True


class FakePipeListener:
    def __init__(self, connections: Sequence[PipeConnection] = ()) -> None:
        self._queue: List[PipeConnection] = list(connections)
        self._lock = threading.Lock()
        self.closed = False

    def push(self, connection: PipeConnection) -> None:
        with self._lock:
            self._queue.append(connection)

    def accept(self, timeout: float) -> Optional[PipeConnection]:
        with self._lock:
            if self._queue:
                return self._queue.pop(0)
        time.sleep(0.002)
        return None

    def close(self) -> None:
        self.closed = True


class FakeWin32:
    """Settable facts for every call of the seam."""

    def __init__(self) -> None:
        self.user_sid = "S-1-5-80-0-0-0-0-1"
        self.privileges: FrozenSet[str] = frozenset({"SeImpersonatePrivilege"})
        # path -> writers; a path not listed is writable by system and administrators only.
        self.writers: Dict[str, FrozenSet[str]] = {}
        self.default_writers: FrozenSet[str] = frozenset(
            {SID_SYSTEM, SID_ADMINISTRATORS}
        )
        self.create_only: Dict[str, FrozenSet[str]] = {}
        self.links: Dict[str, str] = {}
        self.path_entries: List[str] = []
        self.token = TokenFacts(USER_SID, False, 0x2000)
        self.processes: Dict[int, ProcessFacts] = {}
        # Facts a second read of the same pid returns instead, to model a swap.
        self.second_reads: Dict[int, ProcessFacts] = {}
        self.read_pids: List[int] = []
        # When set, reading the client is allowed only while it is impersonated.
        self.bound: Optional[FakePipeConnection] = None
        self.read_fault: Optional[BaseException] = None
        self.process_errors: Dict[int, OSError] = {}
        self.signers: Dict[str, SignerFacts] = {}
        self.locked: List[str] = []
        self.listener = FakePipeListener()
        self.pipe_taken = False
        self.created_pipes: List[Tuple[str, str]] = []
        self.hardened: List[Tuple[str, ...]] = []
        self.harden_error: Optional[Exception] = None
        self.services: Dict[str, Tuple[str, str]] = {}
        self.secured: List[Tuple[str, Tuple[str, ...], Tuple[str, ...]]] = []
        self.token_error: Optional[OSError] = None
        self.opened: List[str] = []
        self.open_error: Optional[OSError] = None
        self.client: Optional["FakeClientPipe"] = None
        self.started: List[str] = []
        self.removed: List[str] = []
        self.state_after_start = "running"

    def process_user_sid(self) -> str:
        return self.user_sid

    def has_privilege(self, name: str) -> bool:
        return name in self.privileges

    def write_principals(self, path: str, ancestor: bool = False) -> FrozenSet[str]:
        found = self.writers.get(path, self.default_writers)
        # Those who may only add entries matter for the object itself, not above it.
        return found if ancestor else found | self.create_only.get(path, frozenset())

    def realpath(self, path: str) -> str:
        return self.links.get(path, path)

    def machine_path(self) -> Sequence[str]:
        return list(self.path_entries)

    def create_pipe(self, name: str, allowed_sid: str) -> FakePipeListener:
        if self.pipe_taken:
            raise OSError(5, "access denied: the pipe name is taken")
        self.created_pipes.append((name, allowed_sid))
        return self.listener

    def _require_impersonation(self) -> None:
        if self.bound is not None and not self.bound.impersonating:
            raise AssertionError("the client was read while not impersonated")

    def open_pipe(self, name: str, timeout: float):  # type: ignore[no-untyped-def]
        self.opened.append(name)
        if self.open_error is not None:
            raise self.open_error
        assert self.client is not None
        return self.client

    def token_facts(self) -> TokenFacts:
        self._require_impersonation()
        if self.token_error is not None:
            raise self.token_error
        return self.token

    def process_facts(self, pid: int) -> ProcessFacts:
        self._require_impersonation()
        if self.read_fault is not None:
            raise self.read_fault
        seen = self.read_pids.count(pid)
        self.read_pids.append(pid)
        if pid in self.process_errors:
            raise self.process_errors[pid]
        if seen and pid in self.second_reads:
            return self.second_reads[pid]
        if pid not in self.processes:
            raise OSError(87, "no such process")
        return self.processes[pid]

    def signer_facts(self, path: str) -> SignerFacts:
        return self.signers.get(path, SignerFacts(False, "", ""))

    def open_locked(self, path: str) -> "contextlib.AbstractContextManager[None]":
        @contextlib.contextmanager
        def held() -> Iterator[None]:
            self.locked.append(path)
            try:
                yield
            finally:
                self.locked.remove(path)

        return held()

    def run_service(self, name: str, main: Callable[[Callable[[], bool]], int]) -> int:
        return main(lambda: False)

    def install_service(self, name: str, command: str, account: str) -> None:
        self.services[name] = (command, account)

    def start_service(self, name: str) -> None:
        self.started.append(name)

    def service_state(self, name: str) -> str:
        if name not in self.services:
            return "absent"
        return self.state_after_start if name in self.started else "stopped"

    def remove_service(self, name: str) -> None:
        self.services.pop(name, None)
        self.removed.append(name)

    def service_exists(self, name: str) -> bool:
        return name in self.services

    def secure_folder(
        self, path: str, writers: Sequence[str], readers: Sequence[str]
    ) -> None:
        self.secured.append((path, tuple(writers), tuple(readers)))

    def harden_process(self, allowed_sids: Sequence[str]) -> None:
        if self.harden_error is not None:
            raise self.harden_error
        self.hardened.append(tuple(allowed_sids))


class ScriptedSource:
    """A byte source for the framing readers: scripted data, optional drip and stall."""

    def __init__(
        self,
        data: bytes = b"",
        *,
        drip: bool = False,
        stall: bool = False,
        clock: "Optional[FakeClock]" = None,
        seconds_per_read: float = 0.0,
    ) -> None:
        self._data = bytearray(data)
        self._drip = drip
        self._stall = stall
        self._clock = clock
        self._seconds = seconds_per_read
        self.bytes_asked = 0
        self.timeouts: List[float] = []

    def read(self, size: int, timeout: float) -> bytes:
        self.timeouts.append(timeout)
        if self._clock is not None:
            self._clock.advance(self._seconds)
        if not self._data:
            if self._stall:
                raise TimeoutError()
            return b""
        take = 1 if self._drip else size
        self.bytes_asked += take
        chunk = bytes(self._data[:take])
        del self._data[:take]
        return chunk


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class RecordingSink:
    """What the service wrote, with each write's deadline."""

    def __init__(self) -> None:
        self.parts: List[bytes] = []
        self.deadlines: List[float] = []
        self.fail_after: Optional[int] = None
        self.error: BaseException = TimeoutError()

    def write(self, data: bytes, timeout: float) -> None:
        if self.fail_after is not None and len(self.parts) >= self.fail_after:
            raise self.error
        self.parts.append(data)
        self.deadlines.append(timeout)

    @property
    def data(self) -> bytes:
        return b"".join(self.parts)


class FakeUpstreamResponse:
    def __init__(
        self,
        status: int = 200,
        headers: Sequence[Tuple[str, str]] = (),
        chunks: Sequence[bytes] = (),
        reason: str = "OK",
        on_read: Optional[Callable[[int], None]] = None,
        read_error: Optional[BaseException] = None,
    ) -> None:
        self.status = status
        self.reason = reason
        self._headers = list(headers)
        self._chunks = list(chunks)
        self._on_read = on_read
        self._read_error = read_error
        self.reads = 0
        self.closed = False
        self.waits: List[float] = []

    def wait_at_most(self, seconds: float) -> None:
        self.waits.append(seconds)

    def headers(self) -> List[Tuple[str, str]]:
        return list(self._headers)

    def read(self, size: int) -> bytes:
        self.reads += 1
        if self._on_read is not None:
            self._on_read(self.reads)
        if self._read_error is not None:
            raise self._read_error
        return self._chunks.pop(0) if self._chunks else b""

    def close(self) -> None:
        self.closed = True


class FakeUpstream:
    """A connector that records what was sent and answers as scripted."""

    def __init__(
        self,
        response: Optional[FakeUpstreamResponse] = None,
        *,
        connect_error: Optional[BaseException] = None,
        send_error: Optional[BaseException] = None,
    ) -> None:
        self.response = response or FakeUpstreamResponse()
        self.connect_error = connect_error
        self.send_error = send_error
        self.connects: List[Tuple[str, str]] = []
        self.sent: List[Tuple[str, str, List[Tuple[str, str]], bytes]] = []
        self.closed = 0

    def __call__(self, proxy, address, limits):  # type: ignore[no-untyped-def]
        if self.connect_error is not None:
            raise self.connect_error
        self.connects.append((proxy.host, address))
        return self

    def send(self, method, path, headers, body):  # type: ignore[no-untyped-def]
        if self.send_error is not None:
            raise self.send_error
        self.sent.append((method, path, list(headers), body))
        return self.response

    def close(self) -> None:
        self.closed += 1


class FakeClientPipe:
    """The client end of the pipe: scripted answer bytes, recorded request bytes."""

    def __init__(
        self,
        answer: bytes = b"",
        *,
        owner: str = "",
        clock: Optional[FakeClock] = None,
        drip: bool = False,
        seconds_per_read: float = 0.0,
    ) -> None:
        from keysteward.winapi import service_sid

        self.owner = owner or service_sid()
        self.source = ScriptedSource(
            answer, clock=clock, drip=drip, seconds_per_read=seconds_per_read
        )
        self.sent = bytearray()
        self.closed = False

    def read(self, size: int, timeout: float) -> bytes:
        return self.source.read(size, timeout)

    def write(self, data: bytes, timeout: float) -> None:
        self.sent += data

    def server_owner_sid(self) -> str:
        return self.owner

    def close(self) -> None:
        self.closed = True
