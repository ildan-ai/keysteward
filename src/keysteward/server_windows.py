"""The pipe loop on Windows: one client per thread, every request checked before it is served.

The service starts idle and holds no key. `load` (from the installed entry, with no
agent-session marker, three an hour) reads the keys once after one approval;
`stop` wipes them; `status` reports the state. A `request` runs the proxy for a
sanctioned program. A `get` is always `proxy-only`: no operation returns a key.
"""

from __future__ import annotations

import json
import threading
import time
from typing import Callable, Dict, List, Mapping, Optional, Tuple, Union

from keysteward.config import ProxyLimits
from keysteward.errors import BrokerError
from keysteward.peer.windows import (
    ENTRY,
    TOOL,
    USER,
    RefuseAll,
    WindowsPeerVerifier,
    WindowsVerdict,
)
from keysteward.proxy import (
    HEADER_SECONDS,
    MAX_HEADER_LINE,
    Malformed,
    Outcome,
    ProxyHandler,
    RequestHeader,
    Stream,
    audit_line,
    parse_request_header,
)
from keysteward.ratelimit import RateLimiter
from keysteward.table import KeyTable
from keysteward.winapi import PipeConnection, PipeListener, Win32

POLL_SECONDS = 0.25
ANSWER_SECONDS = 30.0
# Open connections served at once; the next is dropped unread.
MAX_CONCURRENT_HANDLERS = 16
LOADS_PER_HOUR = 3
# Refusals audited line by line; the rest are answered, not logged.
REFUSALS_PER_MINUTE = 30
REFUSALS_PER_HOUR = 600
REFUSAL_RESULTS = ("malformed", "unknown-service", "peer-refused", "proxy-only")

Verifier = Union[WindowsPeerVerifier, RefuseAll]

IDLE, LOADED, EXPIRED = "idle", "loaded", "expired"


class AuditSink:
    """Writes audit lines, but not a flood of refusals: one summary line says so."""

    def __init__(self, write: Callable[[str], None]) -> None:
        self._write = write
        self._refusals = RateLimiter(
            total=REFUSALS_PER_HOUR, per_service=REFUSALS_PER_MINUTE
        )
        self._suppressed_logged = float("-inf")
        self._lock = threading.Lock()

    def __call__(self, line: str) -> None:
        result = line.rsplit(" result=", 1)[-1]
        result = result.split(" ", 1)[0]
        if result not in REFUSAL_RESULTS or self._refusals.admit("refusal"):
            self._write(line)
            return
        now = time.monotonic()
        with self._lock:
            if now - self._suppressed_logged < 60:
                return
            self._suppressed_logged = now
        self._write(
            f"audit suppressed: refusals past {REFUSALS_PER_MINUTE} a minute "
            "are answered but not logged one by one"
        )


class WindowsServer:
    """The pipe, the key table and the per-request decision."""

    def __init__(
        self,
        win: Win32,
        table: KeyTable,
        verifier: Verifier,
        handler: ProxyHandler,
        loader: Callable[[], None],
        *,
        pipe: str,
        user_sid: str,
        services: Tuple[str, ...],
        stamp: Callable[[], str],
        elapsed: Callable[[], float],
        max_seconds: float,
        limits: ProxyLimits,
        scopes: Mapping[str, Tuple[str, ...]],
        audit: Callable[[str], None],
    ) -> None:
        self._win = win
        self._table = table
        self._verifier = verifier
        self._handler = handler
        self._loader = loader
        self._pipe = pipe
        self._user_sid = user_sid
        self._services = services
        # Fail closed: a tool with no named scope serves no request.
        self._scopes = {name: frozenset(items) for name, items in scopes.items()}
        self._audit = audit
        self._stamp = stamp
        self._elapsed = elapsed
        self._max_seconds = max_seconds
        self._limits = limits
        self._loads = RateLimiter(total=LOADS_PER_HOUR, per_service=LOADS_PER_HOUR)
        self._lock = threading.Lock()
        self._load_lock = threading.Lock()
        self._loaded_at: Optional[float] = None
        # Counts stops, so a load that was waiting for its approval can tell it was stopped.
        self._epoch = 0
        self._stopping = False
        self._listener: Optional[PipeListener] = None
        self._accepter: Optional[threading.Thread] = None
        self._handlers: List[threading.Thread] = []

    # ---------------------------- lifecycle ----------------------------------

    def bind(self) -> None:
        """Takes the pipe name first; a squatter makes the service fail to start."""
        try:
            self._listener = self._win.create_pipe(self._pipe, self._user_sid)
        except OSError as exc:
            raise BrokerError(
                f"cannot create the pipe {self._pipe} as its first instance: "
                f"{exc.strerror}"
            ) from None
        self._accepter = threading.Thread(target=self._accept_loop, daemon=True)
        self._accepter.start()

    def stop(self) -> None:
        """Wipes the table first, then closes the pipe."""
        with self._lock:
            self._stopping = True
        self._table.wipe()
        if self._accepter is not None:
            self._accepter.join(timeout=5)
        if self._listener is not None:
            self._listener.close()
            self._listener = None
        with self._lock:
            handlers = list(self._handlers)
        for thread in handlers:
            thread.join(timeout=ANSWER_SECONDS + 1)

    def state(self) -> str:
        """idle before a load, loaded inside the cap, expired after it (the table wiped)."""
        with self._lock:
            loaded_at = self._loaded_at
        if loaded_at is None:
            return IDLE
        if self._elapsed() - loaded_at >= self._max_seconds:
            self._table.wipe()
            return EXPIRED
        return LOADED

    def seconds_left(self) -> int:
        with self._lock:
            loaded_at = self._loaded_at
        if loaded_at is None:
            return 0
        return max(0, int(self._max_seconds - (self._elapsed() - loaded_at)))

    def cap_at(self) -> float:
        """The wall-clock time the held keys are wiped, or now when none are held."""
        return time.time() + self.seconds_left()

    # ------------------------------ accepting --------------------------------

    def _accept_loop(self) -> None:
        while not self._stopping:
            listener = self._listener
            if listener is None:
                return
            try:
                conn = listener.accept(POLL_SECONDS)
            except OSError:
                return
            if conn is None:
                continue
            thread = threading.Thread(target=self._serve, args=(conn,), daemon=True)
            with self._lock:
                self._handlers = [h for h in self._handlers if h.is_alive()]
                if len(self._handlers) >= MAX_CONCURRENT_HANDLERS:
                    conn.close()
                    continue
                self._handlers.append(thread)
            thread.start()

    def _serve(self, conn: PipeConnection) -> None:
        try:
            self._dispatch(conn)
        except (OSError, BrokerError):
            # A client that vanished, or a thread that must not go on: drop it.
            pass
        finally:
            conn.close()

    # ------------------------------ one request -------------------------------

    def _dispatch(self, conn: PipeConnection) -> None:
        stream = Stream(conn)
        try:
            line = stream.read_line(MAX_HEADER_LINE, HEADER_SECONDS)
            header = parse_request_header(line, self._limits)
        except Malformed:
            self._refuse(conn, "malformed", conn.client_pid(), 0, "-")
            return
        if header.op == "get":
            self._reply(conn, {"ok": False, "code": "proxy-only"})
            self._control(conn.client_pid(), 0, "none", "get", "proxy-only")
        elif header.op == "request":
            self._request(conn, stream, header)
        elif header.op == "status":
            self._status(conn)
        elif header.op == "load":
            self._load(conn)
        else:
            self._unload(conn)

    def _request(
        self, conn: PipeConnection, stream: Stream, header: RequestHeader
    ) -> None:
        verdict = self._verifier.verify(conn, TOOL)
        if not verdict.allowed:
            self._refuse(
                conn, "peer-refused", verdict.pid, verdict.ppid, header.service
            )
            return
        if header.service not in self._scopes.get(verdict.tool, frozenset()):
            self._refuse_scope(conn, header.service, verdict)
            return
        if self.state() == EXPIRED:
            self._reply(conn, {"ok": False, "code": "expired"})
            self._control(verdict.pid, verdict.ppid, verdict.tool, "request", "expired")
            return
        self._handler.handle(
            header,
            stream,
            conn,
            tool=verdict.tool,
            pid=verdict.pid,
            ppid=verdict.ppid,
            still_open=lambda: not self._stopping and self.state() != EXPIRED,
        )

    def _status(self, conn: PipeConnection) -> None:
        verdict = self._verifier.verify(conn, USER)
        if not verdict.allowed:
            self._refuse(conn, "peer-refused", verdict.pid, verdict.ppid, "-")
            return
        state = self.state()
        held = state == LOADED
        self._reply(
            conn,
            {
                "ok": True,
                "state": state,
                "seconds_left": self.seconds_left() if held else 0,
                "services": self._table.names() if held else [],
            },
        )

    def _load(self, conn: PipeConnection) -> None:
        verdict = self._verifier.verify(conn, ENTRY)
        if not verdict.allowed:
            self._refuse(conn, "peer-refused", verdict.pid, verdict.ppid, "-")
            return
        pid, ppid = verdict.pid, verdict.ppid
        with self._load_lock:
            if self.state() == LOADED:
                self._reply(conn, {"ok": True, "state": "already-loaded"})
                self._control(pid, ppid, ENTRY, "load", "already-loaded")
                return
            if not self._loads.admit("load"):
                self._reply(conn, {"ok": False, "code": "rate-limited"})
                self._control(pid, ppid, ENTRY, "load", "rate-limited")
                return
            with self._lock:
                epoch = self._epoch
            try:
                self._loader()
            except BrokerError as exc:
                # The reason never carries a value; it tells the operator what to fix.
                self._table.wipe()
                self._reply(
                    conn, {"ok": False, "code": "not-loaded", "reason": str(exc)}
                )
                self._control(pid, ppid, ENTRY, "load", "not-loaded")
                return
            with self._lock:
                stopped = self._epoch != epoch
                if not stopped:
                    self._loaded_at = self._elapsed()
            if stopped:
                self._table.wipe()
                self._reply(
                    conn,
                    {
                        "ok": False,
                        "code": "not-loaded",
                        "reason": "stopped during the load",
                    },
                )
                self._control(pid, ppid, ENTRY, "load", "not-loaded")
                return
        self._reply(conn, {"ok": True, "state": "loaded"})
        self._control(pid, ppid, ENTRY, "load", "ok")

    def _unload(self, conn: PipeConnection) -> None:
        verdict = self._verifier.verify(conn, ENTRY)
        if not verdict.allowed:
            self._refuse(conn, "peer-refused", verdict.pid, verdict.ppid, "-")
            return
        # The wipe is inside the lock, so a load that starts after this block
        # cannot be wiped by it while still being reported as loaded.
        with self._lock:
            self._epoch += 1
            self._loaded_at = None
            self._table.wipe()
        self._reply(conn, {"ok": True, "state": IDLE})
        self._control(verdict.pid, verdict.ppid, ENTRY, "stop", "ok")

    # ------------------------------- answers ---------------------------------

    @staticmethod
    def _reply(conn: PipeConnection, reply: Dict[str, object]) -> None:
        try:
            conn.write(json.dumps(reply).encode() + b"\n", ANSWER_SECONDS)
        except OSError:
            pass

    def _refuse(
        self, conn: PipeConnection, code: str, pid: int, ppid: int, service: str
    ) -> None:
        self._reply(conn, {"ok": False, "code": code})
        shown = service if service in self._services else "-"
        self._line(shown, pid, ppid, "none", "-", code)

    def _refuse_scope(
        self, conn: PipeConnection, service: str, verdict: WindowsVerdict
    ) -> None:
        self._reply(conn, {"ok": False, "code": "peer-refused"})
        shown = service if service in self._services else "-"
        self._audit(
            self._text(
                shown, verdict.pid, verdict.ppid, verdict.tool, "-", "peer-refused"
            )
            + " why=scope"
        )

    def _line(
        self, service: str, pid: int, ppid: int, tool: str, method: str, result: str
    ) -> None:
        self._audit(self._text(service, pid, ppid, tool, method, result))

    def _text(
        self, service: str, pid: int, ppid: int, tool: str, method: str, result: str
    ) -> str:
        return audit_line(
            self._stamp(),
            service=service,
            pid=pid,
            ppid=ppid,
            tool=tool,
            method=method,
            host="-",
            path="-",
            outcome=Outcome(result=result),
            seconds=0.0,
        )

    def _control(self, pid: int, ppid: int, tool: str, verb: str, result: str) -> None:
        self._line("-", pid, ppid, tool, verb, result)
