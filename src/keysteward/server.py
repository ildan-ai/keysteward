"""The accept loop on a Unix socket and the per-request decision."""

from __future__ import annotations

import json
import os
import socket
import stat
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from keysteward import proxy as px
from keysteward.errors import BrokerError
from keysteward.grants import Grants, Placement
from keysteward.peer.base import PeerVerdict, PeerVerifier
from keysteward.ratelimit import (
    HAND_OUT_CEILING,
    HOUR_CEILING,
    SERVICE_MINUTE_CEILING,
    HourLimiter,
    RateLimiter,
    hand_out_limiter,
)
from keysteward.table import KeyTable

HEARTBEAT_SECONDS = 30
POLL_SECONDS = 0.25
REQUEST_TIMEOUT_SECONDS = 5

# A refusal drain runs to the client's end of input, bounded in time; long
# enough that a client still sending a several-megabyte body can finish and
# still read the answer.
DRAIN_SECONDS = 2.0
MAX_REQUEST_BYTES = 512
# Refused requests that are audited line by line; the rest are answered, not logged.
REFUSALS_PER_MINUTE = 30
REFUSALS_PER_HOUR = 600
REFUSAL_CODES = ("malformed", "unknown-service", "peer-refused", "proxy-only")
# Open connections served at once; the next is dropped unread. It is the highest
# proxy connection total (16) plus 8 handlers that proxy requests alone can never
# fill, so slot holders cannot starve a hand-out read. It reserves no handler for
# any kind of connection: one that never takes a slot can still fill the spare 8.
MAX_CONCURRENT_HANDLERS = 24
# Every code an answer can carry.
CODES = (
    "unknown-service",
    "not-loaded",
    "peer-refused",
    "proxy-only",
    "rate-limited",
    "expired",
    "malformed",
)
# The results of a read that reached the key table: the audit line names the mode.
HAND_OUT_RESULTS = ("ok", "rate-limited", "not-loaded")


class SocketEndpoint:
    """The accepted socket as a proxy Source and Sink.

    Every read or write sets the socket timeout for the call, so the caller
    fixes one deadline per chunk rather than per connection.
    """

    def __init__(self, conn: socket.socket) -> None:
        self._conn = conn

    def read(self, size: int, timeout: float) -> bytes:
        self._conn.settimeout(timeout)
        return self._conn.recv(size)

    def write(self, data: bytes, timeout: float) -> None:
        self._conn.settimeout(timeout)
        self._conn.sendall(data)


class Server:
    """The socket, the table and the per-request decision."""

    def __init__(
        self,
        table: KeyTable,
        verifier: PeerVerifier,
        path: str,
        *,
        services: Tuple[str, ...],
        scopes: Mapping[str, Tuple[str, ...]],
        get_services: Tuple[str, ...],
        log: Callable[[str], None],
        elapsed: Callable[[], float],
        max_seconds: float,
        limiter: Optional[RateLimiter] = None,
        hand_out: Optional[HourLimiter] = None,
        proxy_factory: Optional[
            Callable[[Callable[[str], None]], px.ProxyHandler]
        ] = None,
        grants: Optional[Grants] = None,
    ) -> None:
        self._table = table
        # Without a grants table every line reads `session=-` and nothing is cut.
        self._grants = grants
        self._verifier = verifier
        self._services = frozenset(services)
        # What each listed tool may ask for, and what is handed out at all: the
        # per-request decision reads only these, never the config.
        self._scopes = {name: frozenset(items) for name, items in scopes.items()}
        self._get_services = frozenset(get_services)
        self._path = path
        self._log = log
        self._elapsed = elapsed
        self._max_seconds = max_seconds
        self._limiter = limiter if limiter is not None else RateLimiter()
        # A limiter built by any path other than the factory must not serve above
        # the ceilings. Written as "not within" so NaN, which is neither above nor
        # below anything, is refused too.
        if not (
            self._limiter.total <= HOUR_CEILING
            and self._limiter.per_service <= SERVICE_MINUTE_CEILING
        ):
            raise BrokerError("the read limiter is above the ceilings fixed in code")
        # The hand-out hour bound is built by its factory, or it is the default.
        # Anything else must prove it is a whole number within the ceiling.
        self._hand_out = hand_out if hand_out is not None else hand_out_limiter()
        bound = getattr(self._hand_out, "limit", None)
        if (
            type(self._hand_out) is not HourLimiter
            or isinstance(bound, bool)
            or not isinstance(bound, int)
            or not 1 <= bound <= HAND_OUT_CEILING
        ):
            raise BrokerError("the hand-out limiter is above the ceiling fixed in code")
        self._refusals = RateLimiter(
            total=REFUSALS_PER_HOUR, per_service=REFUSALS_PER_MINUTE
        )
        self._suppressed_logged = float("-inf")
        self._stopping = False
        self.failed = threading.Event()  # set when the serving thread gave up for good
        self._lock = threading.Lock()
        self._inode = -1
        self._lock_fd = -1
        self._listener: Optional[socket.socket] = None
        self._accepter: Optional[threading.Thread] = None
        self._handlers: List[threading.Thread] = []
        # The proxy handler is built once, with the server's own audit writer, so
        # its lines pass the same refusal bounds as the get path.
        self._proxy: Optional[px.ProxyHandler] = (
            proxy_factory(self._handler_log) if proxy_factory is not None else None
        )

    def _handler_log(self, line: str) -> None:
        """Audit a proxy handler line under the refusal bounds of the get path."""
        mark = line.rfind(" result=")
        token = line[mark + len(" result=") :].split(" ", 1)[0] if mark >= 0 else ""
        if token in REFUSAL_CODES and not self._refusals.admit("refusal"):
            self._note_suppressed()
            return
        self._log(line)

    def acquire(self) -> None:
        """Takes the private directory and the start lock, before any key read."""
        import fcntl  # POSIX only; this class serves a Unix socket

        directory = os.path.dirname(self._path)
        os.makedirs(directory, mode=0o700, exist_ok=True)
        if os.stat(directory).st_uid != os.getuid():
            raise BrokerError("the socket directory is not owned by this user")
        os.chmod(directory, 0o700)
        fd = os.open(self._path + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            raise BrokerError("another keysteward holds this socket") from None
        self._lock_fd = fd
        try:
            self._refuse_if_served()
        except BaseException:
            self._release_lock()
            raise

    def bind(self) -> None:
        try:
            if not stat.S_ISSOCK(os.lstat(self._path).st_mode):
                raise BrokerError(
                    "the socket path is not a socket; refusing to remove it"
                )
            os.unlink(self._path)
        except FileNotFoundError:
            pass
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        # The socket file is born mode 0600, with no window at a wider mode.
        previous = os.umask(0o177)
        try:
            listener.bind(self._path)
        except OSError as exc:
            listener.close()
            raise BrokerError(f"cannot open the socket: {exc.strerror}") from None
        finally:
            os.umask(previous)
        listener.listen(8)
        listener.settimeout(POLL_SECONDS)
        self._inode = os.stat(self._path).st_ino
        self._listener = listener
        self._accepter = threading.Thread(target=self._accept_loop, daemon=True)
        self._accepter.start()

    def _refuse_if_served(self) -> None:
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(REQUEST_TIMEOUT_SECONDS)
        try:
            probe.connect(self._path)
        except OSError:
            return
        finally:
            probe.close()
        raise BrokerError("another keysteward is already serving the socket")

    def _release_lock(self) -> None:
        """Close the start lock once, whoever asks: the descriptor is taken under the lock."""
        with self._lock:
            fd, self._lock_fd = self._lock_fd, -1
        if fd >= 0:
            os.close(fd)

    def stop(self) -> None:
        """Wipes the table first, then closes and unlinks the socket."""
        with self._lock:
            self._stopping = True
        self._table.wipe()
        if self._accepter is not None:
            self._accepter.join(timeout=5)
        if self._listener is not None:
            self._listener.close()
            self._listener = None
        try:
            if os.stat(self._path).st_ino == self._inode:
                os.unlink(self._path)
        except OSError:
            pass
        with self._lock:
            handlers = list(self._handlers)
        for thread in handlers:
            thread.join(timeout=REQUEST_TIMEOUT_SECONDS + 1)
        self._release_lock()

    def _accept_loop(self) -> None:
        while not self._stopping:
            assert self._listener is not None
            try:
                conn, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            thread = threading.Thread(target=self._serve, args=(conn,), daemon=True)
            with self._lock:
                self._handlers = [h for h in self._handlers if h.is_alive()]
                over = len(self._handlers) >= MAX_CONCURRENT_HANDLERS
                if not over:
                    self._handlers.append(thread)
            if over:
                # Past the bound the connection is dropped unread: a flood of
                # idle connections must not grow threads without limit. The
                # drop is audited under the refusal bound so a flood cannot
                # fill the log; the audit is done outside the lock.
                if self._refusals.admit("refusal"):
                    self._audit("-", 0, "none", "limit", "why=handlers")
                else:
                    self._note_suppressed()
                conn.close()
                continue
            thread.start()

    def _serve(self, conn: socket.socket) -> None:
        try:
            # One buffered stream over the socket: bytes read past the first line
            # stay for the body, so a v2 request never loses a buffered byte.
            stream = px.Stream(SocketEndpoint(conn))
            try:
                line = stream.read_line(px.MAX_HEADER_LINE, REQUEST_TIMEOUT_SECONDS)
            except px.Malformed:
                # No line feed, too long or too slow: the same answer for both
                # shapes, audited as the get path audits its malformed reads.
                self._refuse(conn, "-", 0, "none", "malformed")
                return
            if self._is_v2(line):
                if self._proxy is None:
                    # Without a proxy the daemon serves 0.1 only: malformed, as it
                    # answers any line it does not know.
                    self._refuse(conn, "-", 0, "none", "malformed")
                    return
                self._serve_request(conn, stream, line)
                return
            self._serve_get(conn, line)
        except OSError:
            pass
        finally:
            conn.close()

    @staticmethod
    def _is_v2(line: bytes) -> bool:
        """Whether the line asks for a v2 proxy request."""
        try:
            parsed = json.loads(line)
        except (ValueError, RecursionError):
            return False
        return (
            isinstance(parsed, dict)
            and type(parsed.get("v")) is int
            and parsed["v"] == 2
            and parsed.get("op") == "request"
        )

    def _refusal_payload(
        self,
        service: str,
        pid: int,
        tool: str,
        code: str,
        field: Optional[str] = None,
        reason: Optional[str] = None,
        session: str = "-",
    ) -> bytes:
        """Builds a refusal answer under the refusal bounds."""
        reply: Dict[str, object] = {"ok": False, "code": code}
        if reason is not None:
            reply["reason"] = reason
        if code in REFUSAL_CODES and not self._refusals.admit("refusal"):
            # A flood of bad requests is answered, but neither audited line by
            # line nor allowed to fill the log; one summary line says so.
            reply["code"] = "rate-limited"
            self._note_suppressed()
        else:
            self._audit(service, pid, tool, code, field, session=session)
        return json.dumps(reply).encode() + b"\n"

    def _refuse(
        self,
        conn: socket.socket,
        service: str,
        pid: int,
        tool: str,
        code: str,
        field: Optional[str] = None,
        reason: Optional[str] = None,
        session: str = "-",
    ) -> None:
        """Sends a refusal answer under the refusal bounds, then drains."""
        payload = self._refusal_payload(
            service, pid, tool, code, field, reason, session
        )
        try:
            SocketEndpoint(conn).write(payload, px.WRITE_SECONDS)
        except OSError:
            return
        limit = (
            self._proxy.limits.request_bytes + px.MAX_HEADER_LINE
            if self._proxy is not None
            else px.MAX_HEADER_LINE
        )
        self._drain_after_refusal(conn, limit)

    @staticmethod
    def _drain_after_refusal(conn: socket.socket, limit: int) -> None:
        """Half-closes and drains to end of input, so the answer stays readable.

        A Unix socket resets its peer when it closes with unread input, so a
        client still sending a body larger than the old fixed cap would lose
        the refusal answer; the drain runs to the client's end of input,
        bounded by the protocol's own byte bound and by DRAIN_SECONDS.
        """
        try:
            conn.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        deadline = time.monotonic() + DRAIN_SECONDS
        drained = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0 or drained >= limit:
                return
            conn.settimeout(remaining)
            try:
                chunk = conn.recv(65536)
            except OSError:
                return
            if not chunk:
                return
            drained += len(chunk)

    def _sink(self, conn: Any) -> px.Sink:
        """The connection as a Sink the proxy handler writes through."""
        return SocketEndpoint(conn)

    def _serve_request(self, conn: Any, stream: px.Stream, line: bytes) -> None:
        """The v2 proxy request: every refusal before any upstream connection."""
        assert self._proxy is not None
        handler = self._proxy
        try:
            header = px.parse_request_header(line, handler.limits, version=2)
        except px.Malformed:
            self._refuse(conn, "-", 0, "none", "malformed")
            return
        verdict = self._verifier.verify(conn)
        tool = verdict.tool or "none"
        if not verdict.allowed:
            why = f"why={verdict.why}" if verdict.why is not None else None
            self._refuse(conn, header.service, verdict.pid, tool, "peer-refused", why)
            return
        service = header.service
        if service not in self._services:
            self._refuse(conn, service, verdict.pid, tool, "unknown-service")
            return
        if self._stopping or self._elapsed() >= self._max_seconds:
            self._refuse(conn, service, verdict.pid, tool, "expired")
            return
        # The scope is judged only for an allowed peer, so an unlisted process
        # learns nothing about which services are get and which are proxy.
        if service not in self._scopes.get(tool, frozenset()):
            self._refuse(conn, service, verdict.pid, tool, "peer-refused", "why=scope")
            return
        # The session is derived only for a peer and a scope that passed, so a
        # refused probe mints no row and reads `session=-`.
        try:
            placement = self._place(verdict, tool)
        except Exception as exc:
            # Fail closed: no key is read and no upstream connection is made.
            self._log(f"keysteward: internal error in a session ({type(exc).__name__})")
            self._refuse(conn, service, verdict.pid, tool, "peer-refused")
            return
        label = placement.label if placement is not None else "-"
        if placement is not None and placement.cut:
            self._refuse(
                conn,
                service,
                verdict.pid,
                tool,
                "peer-refused",
                "why=session-cut",
                session=label,
            )
            return
        if service in self._get_services:
            self._refuse(
                conn,
                service,
                verdict.pid,
                tool,
                "unknown-service",
                reason=f"{service} is a get service; ask with get",
                session=label,
            )
            return
        try:
            handler.handle(
                header,
                stream,
                self._sink(conn),
                tool=tool,
                pid=verdict.pid,
                session=label,
                grant=placement,
                still_open=lambda: (
                    not self._stopping
                    and self._elapsed() < self._max_seconds
                    and not (placement is not None and placement.cut)
                ),
            )
        except OSError:
            pass
        except Exception as exc:
            # Never the message: no value can ride in an exception text.
            self._log(f"keysteward: internal error in a request ({type(exc).__name__})")

    def _place(self, verdict: PeerVerdict, tool: str) -> Optional[Placement]:
        """The session or pool of a request, None when this server keeps no sessions."""
        if self._grants is None:
            return None
        return self._grants.place(verdict, tool)

    def _serve_get(self, conn: socket.socket, line: bytes) -> None:
        try:
            payload = self._get_payload(conn, line)
            conn.sendall(payload)
            self._discard_unread(conn)
        except OSError:
            pass
        finally:
            conn.close()

    def _get_payload(self, conn: Any, line: bytes) -> bytes:
        """Decides a get request, audits it and builds the answer bytes."""
        placed: List[Placement] = []
        service, code, pid, tool, value, field, session = self._decide_session(
            conn, line, placed
        )
        if (
            value is None
            and code in REFUSAL_CODES
            and not self._refusals.admit("refusal")
        ):
            # A flood of bad requests is answered, but neither audited line by
            # line nor allowed to fill the log; one summary line says so.
            code = "rate-limited"
            self._note_suppressed()
        elif value is not None:
            # An ok line followed by an expired line for the same pid means the
            # cap passed during the reply and the value was withheld at the send.
            self._audit(service, pid, tool, "ok", mode="hand-out", session=session)
        else:
            # A read that reached the key table names its mode; a refusal made
            # before that (peer, scope, unknown service) names none.
            self._audit(
                service,
                pid,
                tool,
                code,
                field,
                mode="hand-out" if code in HAND_OUT_RESULTS else None,
                session=session,
            )
        if value is not None:
            reply: Dict[str, object] = {"ok": True, "value": value}
        else:
            reply = {"ok": False, "code": code}
        payload = json.dumps(reply).encode() + b"\n"
        if value is not None and (
            self._stopping or self._elapsed() >= self._max_seconds
        ):
            # Judged last, after the reply is built: logging and serializing take
            # time, and nothing but the send follows this check.
            payload = json.dumps({"ok": False, "code": "expired"}).encode() + b"\n"
            self._audit(service, pid, "none", "expired", session=session)
        elif value is not None and placed and placed[0].cut:
            # A cut latched after the decision still ends the hand-out: this is the
            # last look, and only the send follows it.
            payload = json.dumps({"ok": False, "code": "peer-refused"}).encode()
            payload += b"\n"
            self._audit(
                service, pid, tool, "peer-refused", "why=session-cut", session=session
            )
        return payload

    def _note_suppressed(self) -> None:
        now = time.monotonic()
        with self._lock:
            if now - self._suppressed_logged < 60:
                return
            self._suppressed_logged = now
        self._log(
            f"audit suppressed: refusals past {REFUSALS_PER_MINUTE} a minute "
            "are answered but not logged one by one"
        )

    @staticmethod
    def _discard_unread(conn: socket.socket) -> None:
        """Closing with unread input resets the connection and can lose the answer."""
        conn.settimeout(0.2)
        try:
            conn.recv(65536)
        except OSError:
            pass

    def _decide(
        self, conn: Any, line: bytes
    ) -> Tuple[str, str, int, str, Optional[str], Optional[str]]:
        """(service, code, peer pid, tool matched, value, audit field).

        The value only on success. The field is `limit=<bound>` for a read-limiter
        refusal and `why=<reason>` for a peer refusal that names one (Linux).
        """
        return self._decide_session(conn, line)[:6]

    def _decide_session(
        self, conn: Any, line: bytes, placed: Optional[List[Placement]] = None
    ) -> Tuple[str, str, int, str, Optional[str], Optional[str], str]:
        """`_decide` and the session label the request was counted under.

        `placed` receives the session row once there is one, so the caller can look
        at its cut again right before the bytes are sent.
        """
        service = self._parse_line(line)
        if service is None:
            return "-", "malformed", 0, "none", None, None, "-"
        if service not in self._services:
            return "-", "unknown-service", 0, "none", None, None, "-"
        if self._stopping or self._elapsed() >= self._max_seconds:
            return service, "expired", 0, "none", None, None, "-"
        verdict = self._verifier.verify(conn)
        tool = verdict.tool or "none"
        if not verdict.allowed:
            why = f"why={verdict.why}" if verdict.why is not None else None
            return service, "peer-refused", verdict.pid, tool, None, why, "-"
        # The scope is judged only for an allowed peer, so an unlisted process
        # learns nothing about which services are get and which are proxy.
        if service not in self._scopes.get(verdict.tool or "", frozenset()):
            return service, "peer-refused", verdict.pid, tool, None, "why=scope", "-"
        try:
            placement = self._place(verdict, tool)
        except Exception as exc:
            # Fail closed: no key is read.
            self._log(f"keysteward: internal error in a session ({type(exc).__name__})")
            return service, "peer-refused", verdict.pid, tool, None, None, "-"
        session = placement.label if placement is not None else "-"
        if placed is not None and placement is not None:
            placed.append(placement)
        if placement is not None and placement.cut:
            why_cut = "why=session-cut"
            return service, "peer-refused", verdict.pid, tool, None, why_cut, session
        if service not in self._get_services:
            return service, "proxy-only", verdict.pid, tool, None, None, session
        # One step under nested locks: the session's own hour is checked first,
        # then the hand-out hour, then the read limiter counts, and each hour is
        # counted only when everything after it admitted, so a refused read is
        # counted by none of them and two reads cannot both take the last place.
        held = placement

        def shared() -> Optional[str]:
            return self._hand_out.admit_through(service, self._limiter.admit_why)

        if held is None:
            limit = shared()
        else:
            limit = held.admit_through(service, shared)
        if limit is not None:
            refused = f"limit={limit}"
            return service, "rate-limited", verdict.pid, tool, None, refused, session
        value = self._table.get(service)
        # Judged after the read, so no value leaves once the cap has passed or the
        # session was cut while the read was under way.
        if self._stopping or self._elapsed() >= self._max_seconds:
            return service, "expired", verdict.pid, tool, None, None, session
        if placement is not None and placement.cut:
            why_cut = "why=session-cut"
            return service, "peer-refused", verdict.pid, tool, None, why_cut, session
        if value is None:
            return service, "not-loaded", verdict.pid, tool, None, None, session
        return service, "ok", verdict.pid, tool, value, None, session

    def _parse_line(self, line: bytes) -> Optional[str]:
        """The requested service name, or None for anything but the one shape.

        The line is already read and terminated by the caller; only
        the 0.1 bound (line plus its line feed) and the shape are judged here.
        """
        if len(line) + 1 > MAX_REQUEST_BYTES:
            return None
        try:
            request = json.loads(line)
        except (ValueError, RecursionError):
            return None
        if (
            not isinstance(request, dict)
            or set(request) != {"v", "service"}
            or request["v"] != 1
            or isinstance(request["v"], bool)
            or not isinstance(request["service"], str)
        ):
            return None
        return request["service"]

    def _audit(
        self,
        service: str,
        pid: int,
        tool: str,
        result: str,
        field: Optional[str] = None,
        mode: Optional[str] = None,
        session: str = "-",
    ) -> None:
        # Never a value. An unknown or hostile service name is cut to a safe shape.
        shown = service if service in self._services else "-"
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        # Only a read-limiter refusal names the bound, and only a Linux peer
        # refusal names its reason, from a closed list: never a path or a value.
        which = f" {field}" if field is not None else ""
        # The mode is one of two fixed words, put before `tool=` so the end of
        # the line, which readers match on, is as it was.
        kind = f" mode={mode}" if mode is not None else ""
        # The session label is the last field, after any `limit=` or `why=`, so a
        # reader that matches `tool=<T> result=<R>` as a substring still matches.
        self._log(
            f"audit {stamp} service={shown} pid={pid}{kind} tool={tool} "
            f"result={result}{which} session={session}"
        )


def run_until_done(
    server: Server,
    *,
    elapsed: Callable[[], float],
    max_seconds: float,
    wait: Callable[[float], bool],
    heartbeat: Callable[[], None],
) -> None:
    """Serves until the cap on the wall clock, judged in slices, or a stop."""
    while True:
        heartbeat()
        left = max_seconds - elapsed()
        if left <= 0 or wait(min(left, HEARTBEAT_SECONDS)):
            return
