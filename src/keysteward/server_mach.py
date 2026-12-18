"""The macOS request path server: a Mach service judged by audit tokens.

On macOS the daemon serves a Mach service instead of a Unix socket and
judges each request by the audit token the kernel stamps on the message.
It binds no socket and never creates the socket file; the path only names
the instance.
"""

from __future__ import annotations

import contextlib
import json
import os
import struct
import threading
from typing import Any, Callable, Mapping, Optional, Tuple, cast

from keysteward import proxy as px
from keysteward.errors import BrokerError
from keysteward.grants import Grants
from keysteward.mach import (
    COPY_SEND,
    KR_RCV_TIMED_OUT,
    KR_SEND_TIMED_OUT,
    MAX_INLINE_BODY,
    MOVE_SEND_ONCE,
    MSG_ANSWER,
    MSG_CHUNK,
    MSG_END,
    MSG_GET,
    MSG_HELLO,
    MSG_REQUEST,
    REPLY_SEND_MS,
    RIGHT_SEND,
    RIGHT_SEND_ONCE,
    ROUTE_CHECK_IN,
    ROUTE_REGISTER,
    SERVICE_QUEUE_LIMIT,
    Mach,
    Outgoing,
    Received,
    message_consumed,
    service_name,
)
from keysteward.peer.base import PeerVerifier
from keysteward.ratelimit import HourLimiter, RateLimiter
from keysteward.server import (
    MAX_CONCURRENT_HANDLERS,
    MAX_REQUEST_BYTES,
    REQUEST_TIMEOUT_SECONDS,
    Server,
)
from keysteward.table import KeyTable

RECEIVE_POLL_MS = 250
HELLO_ANSWER = json.dumps({"ok": True, "v": 3}).encode() + b"\n"


class BytesSource:
    """A proxy Source over one bytes object: the body of a received message."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._offset = 0

    def read(self, size: int, timeout: float) -> bytes:
        """The next at most `size` bytes, then no bytes at the end of the body."""
        start = self._offset
        if start >= len(self._data):
            return b""
        chunk = self._data[start : start + size]
        self._offset = start + len(chunk)
        return chunk


class RegionSource:
    """A proxy Source over a request's out-of-line region, copied on first read.

    The proxy reads the body only after the sender is judged and allowed, so a
    refused sender's region is never read and is destroyed with its message. A
    region that cannot be read is refused as malformed.
    """

    def __init__(self, msg: Received, limit: int) -> None:
        self._msg = msg
        self._limit = limit
        self._body: Optional[BytesSource] = None

    def read(self, size: int, timeout: float) -> bytes:
        """The next at most `size` bytes of the copied region."""
        if self._body is None:
            data = self._msg.read_ool(0, self._limit)
            if data is None:
                raise px.Malformed("the request region could not be read")
            self._body = BytesSource(data)
        return self._body.read(size, timeout)


class Exchange:
    """One received message as the conn the parent's decision methods take.

    The token is the audit token the kernel stamped on the message, packed
    the way the macOS peer verifier reads it. The reply right and the stream
    port are held here so a single release gives up whatever is left.
    """

    def __init__(self, kernel: Mach, token: bytes, reply: int, stream: int) -> None:
        self.mach = kernel
        self.token = token
        self.reply = reply
        self.stream = stream

    def answer(self, payload: bytes) -> None:
        """One send-once answer; the right is spent whether the send lands."""
        self._answer(payload)

    def answer_or_raise(self, payload: bytes) -> None:
        """The same answer, for a caller that must not go on when it does not land."""
        kr = self._answer(payload)
        if kr is None:
            raise OSError("the reply right is gone")
        if kr == KR_SEND_TIMED_OUT:
            raise TimeoutError("the answer send timed out")
        if kr:
            raise BrokenPipeError("the answer send failed")

    def _answer(self, payload: bytes) -> Optional[int]:
        """Send the answer; None when there was no right to send it with."""
        right = self.reply
        self.reply = 0
        if not right:
            return None
        out = Outgoing(
            dest=right, dest_right=MOVE_SEND_ONCE, msg_id=MSG_ANSWER, body=payload
        )
        kr = self.mach.send(out, REPLY_SEND_MS)
        if kr and kr != KR_SEND_TIMED_OUT:
            # A timed-out send already gave the right back with its buffer.
            self.mach.drop_send(right)
        return kr

    def release(self) -> None:
        """Give up the rights the message handed over and nothing else."""
        if self.stream:
            self.mach.drop_send(self.stream)
            self.stream = 0
        if self.reply:
            self.mach.drop_send(self.reply)
            self.reply = 0


class MachSink:
    """The streamed answer as proxy Sink writes over the service.

    The first write is the answer head and goes to the reply right; every
    later write is one framed piece the proxy core produced, sent to the
    stream port as chunks no larger than the inline body bound.
    """

    def __init__(self, exchange: Exchange, idle_ms: int) -> None:
        self._exchange = exchange
        self._idle_ms = idle_ms
        self._head_pending = True

    def write(self, data: bytes, timeout: float) -> None:
        if self._head_pending:
            # A head that did not land fails the request: the body must not go on
            # to the stream port. The flag stays set, so a later write fails too.
            self._exchange.answer_or_raise(data)
            self._head_pending = False
            return
        if data.startswith(px.END_OF_BODY):
            self._stream(MSG_END, data[len(px.END_OF_BODY) :])
            return
        (length,) = struct.unpack(">I", data[:4])
        rest = data[4:]
        if length != len(rest):
            raise OSError("the framed chunk does not match its length prefix")
        for start in range(0, len(rest), MAX_INLINE_BODY):
            self._stream(MSG_CHUNK, rest[start : start + MAX_INLINE_BODY])

    def _stream(self, msg_id: int, body: bytes) -> None:
        port = self._exchange.stream
        if not port:
            raise OSError("the stream port is gone")
        out = Outgoing(dest=port, dest_right=COPY_SEND, msg_id=msg_id, body=body)
        kr = self._exchange.mach.send(out, self._idle_ms)
        if kr == KR_SEND_TIMED_OUT:
            raise TimeoutError("the stream send timed out")
        if kr:
            raise BrokenPipeError("the stream send failed")


class MachServer(Server):
    """The service name, the receive loop and the per-message decision."""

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
        mach: Optional[Mach] = None,
    ) -> None:
        super().__init__(
            table,
            verifier,
            path,
            services=services,
            scopes=scopes,
            get_services=get_services,
            log=log,
            elapsed=elapsed,
            max_seconds=max_seconds,
            limiter=limiter,
            hand_out=hand_out,
            proxy_factory=proxy_factory,
            grants=grants,
        )
        try:
            self.mach = mach if mach is not None else Mach()
        except (OSError, AttributeError, ValueError) as exc:
            raise BrokerError(
                "the macOS request path could not start "
                f"({type(exc).__name__}: {exc}); refusing to serve"
            ) from None
        self.name = service_name(path)
        self._port = 0
        self._receiver: Optional[threading.Thread] = None

    def _refuse_if_served(self) -> None:
        """One look-up of the name; a resolved name means another server."""
        kr, right = self.mach.look_up(self.name)
        if kr != 0:
            return
        self.mach.drop_send(right)
        raise BrokerError(
            f"another process holds the service name {self.name}; "
            "nothing was read from the password manager"
        )

    def bind(self) -> None:
        """Check the name in, or register it, then start the receive thread."""
        kr_in, port = self.mach.check_in(self.name)
        if kr_in == 0:
            self.mach.set_queue_limit(port, SERVICE_QUEUE_LIMIT)
        else:
            port = self.mach.new_port(SERVICE_QUEUE_LIMIT, send_right=True)
            kr_reg = self.mach.register(self.name, port)
            if kr_reg:
                self.mach.destroy_port(port)
                raise BrokerError(
                    f"cannot register the service {self.name}: "
                    f"{ROUTE_CHECK_IN} returned {kr_in:#x}, "
                    f"{ROUTE_REGISTER} returned {kr_reg:#x}"
                )
        self._port = port
        self._receiver = threading.Thread(
            target=self._receive_loop, name="mach-receive", daemon=True
        )
        self._receiver.start()

    def stop(self) -> None:
        """Wipes the table first, then the thread, the name and the handlers."""
        with self._lock:
            self._stopping = True
        self._table.wipe()
        # Taken under the lock, so a second stop at once finds nothing to join.
        with self._lock:
            receiver, self._receiver = self._receiver, None
        if receiver is not None:
            receiver.join(timeout=5)
        # The name dies with the receive right; nothing else is published.
        self._release_port()
        with self._lock:
            handlers = list(self._handlers)
        for thread in handlers:
            thread.join(timeout=REQUEST_TIMEOUT_SECONDS + 1)
        self._release_lock()

    def _receive_loop(self) -> None:
        """The receive thread: any way out but a stop fails closed."""
        try:
            self._serve_messages()
        except Exception as exc:
            # Never the message: no value can ride in an exception text.
            self._fail(f"the receive loop broke ({type(exc).__name__})")

    def _serve_messages(self) -> None:
        """One message at a time; the timeout is the poll for stopping."""
        while True:
            with self._lock:
                if self._stopping:
                    return
            got = self.mach.receive(self._port, RECEIVE_POLL_MS)
            if isinstance(got, Received):
                try:
                    self.handle_message(got)
                except Exception as exc:
                    # Never the message: no value can ride in an exception text.
                    self._log(
                        "keysteward: internal error in a request "
                        f"({type(exc).__name__})"
                    )
                    got.destroy()
                continue
            if got == KR_RCV_TIMED_OUT:
                continue
            if message_consumed(got):
                # The kernel took a message it could not deliver whole (too
                # large, half delivered, unreadable) and the port still works.
                self._count_malformed(0)
                continue
            self._fail(f"the service port failed (kr {got:#x})")
            return

    def _take_port(self) -> int:
        """The receive right's name, once: whoever takes it releases it."""
        with self._lock:
            port, self._port = self._port, 0
        return port

    def _release_port(self) -> None:
        """Destroy the receive right, so the name dies with it."""
        port = self._take_port()
        if port:
            self.mach.destroy_port(port)

    def _fail(self, reason: str) -> None:
        """The receive thread cannot go on: wipe the keys, release the name, say so.

        A broker that stays alive and answers nothing is worse than one that
        ends, so the daemon is told to exit through `failed`.
        """
        with self._lock:
            if self._stopping:
                return
            self._stopping = True
        # Every step runs whatever the one before it did: a log that cannot be
        # written must not keep a broker that answers nothing alive. The line is
        # the last step before `failed`, so whoever sees `failed` can read it.
        for step in (
            self._table.wipe,
            self._release_port,
            lambda: self._log(f"{reason}; stopping the broker"),
        ):
            with contextlib.suppress(Exception):
                step()
        self.failed.set()

    def _count_malformed(self, pid: int) -> None:
        """One malformed request audited under the same bound refusals use."""
        if self._refusals.admit("refusal"):
            self._audit("-", pid, "none", "malformed")
        else:
            self._note_suppressed()

    def handle_message(self, msg: Received) -> None:
        """Judges and answers one received message."""
        handed_off = False
        try:
            handed_off = self._dispatch(msg)
        finally:
            # Only a running handler thread owns the message; every other
            # path out, even an exception, gives its rights back to the kernel.
            if not handed_off:
                msg.destroy()

    def _dispatch(self, msg: Received) -> bool:
        """Judges one message; True only when a handler thread now owns it."""
        if msg.msg_id == MSG_HELLO:
            if msg.reply_right == RIGHT_SEND_ONCE:
                right = msg.take_reply()
                Exchange(self.mach, b"", right, 0).answer(HELLO_ANSWER)
            return False
        pid = msg.token[5] if msg.token is not None else 0
        if msg.reply_right not in (0, RIGHT_SEND_ONCE):
            # A reply right that cannot be answered once says the message
            # does not follow the shapes this service serves.
            self._count_malformed(pid)
            return False
        uid = os.getuid()
        if msg.token is None or msg.token[1] != uid or msg.token[3] != uid:
            self._reply(
                msg,
                self._refusal_payload("-", pid, "none", "peer-refused", "why=no-token"),
            )
            return False
        parts = self._shape(msg)
        if parts is None:
            self._reply(msg, self._refusal_payload("-", pid, "none", "malformed"))
            return False
        line, body = parts
        token = struct.pack("=8I", *msg.token)
        if msg.reply_right == 0:
            # No reply right: judge and audit, but nothing can be answered
            # and no value may be read for a message that expects no answer.
            verdict = self._verifier.verify(cast(Any, Exchange(self.mach, token, 0, 0)))
            if self._refusals.admit("refusal"):
                self._audit(
                    "-",
                    verdict.pid,
                    verdict.tool or "none",
                    "malformed",
                    "why=no-reply",
                )
            else:
                self._note_suppressed()
            return False
        if msg.msg_id == MSG_GET:
            exchange = Exchange(self.mach, token, msg.take_reply(), 0)
            try:
                exchange.answer(self._get_payload(exchange, line))
            finally:
                exchange.release()
            return False
        if msg.msg_id == MSG_REQUEST:
            stream = msg.take_port(0)
            exchange = Exchange(self.mach, token, msg.take_reply(), stream)
            thread = threading.Thread(
                target=self._serve_exchange,
                args=(exchange, msg, line, body),
                daemon=True,
            )
            with self._lock:
                self._handlers = [h for h in self._handlers if h.is_alive()]
                over = len(self._handlers) >= MAX_CONCURRENT_HANDLERS
                if not over:
                    self._handlers.append(thread)
            if over:
                # Past the bound the request is dropped unread: a flood of
                # handlers must not grow threads without limit. The audit
                # runs under the refusal bound, outside the lock.
                if self._refusals.admit("refusal"):
                    self._audit("-", pid, "none", "limit", "why=handlers")
                else:
                    self._note_suppressed()
                exchange.release()
                return False
            try:
                thread.start()
            except Exception:
                with self._lock:
                    if thread in self._handlers:
                        self._handlers.remove(thread)
                exchange.release()
                raise
            return True
        return False

    def _reply(self, msg: Received, payload: bytes) -> None:
        """One answer to the message's reply right, spent whether it lands."""
        right = msg.take_reply()
        if right:
            Exchange(self.mach, b"", right, 0).answer(payload)

    def _shape(self, msg: Received) -> Optional[Tuple[bytes, Optional[bytes]]]:
        """The request line without its line feed, and the request body.

        The body is None while it is still an unread out-of-line region.
        """
        body = msg.body()
        if not msg.well_formed or body is None:
            return None
        line, sep, rest = body.partition(b"\n")
        if not sep:
            return None
        if msg.msg_id == MSG_GET:
            if msg.descriptors or len(line) > MAX_REQUEST_BYTES - 1:
                return None
            return line, b""
        if msg.msg_id == MSG_REQUEST:
            if self._proxy is None or msg.descriptors not in (
                ["port"],
                ["port", "ool"],
            ):
                return None
            if msg.ports[0][1] != RIGHT_SEND:
                return None
            if msg.descriptors[1:]:
                if rest:
                    return None
                # Only the size is judged here; the bytes are read after the
                # sender is allowed, so nothing of a refused sender's is touched.
                if msg.ool[0][1] > self._proxy.limits.request_bytes:
                    return None
                return line, None
            if len(rest) > self._proxy.limits.request_bytes:
                # The same bound as the region above: a lowered limit holds for
                # an inline body too.
                return None
            return line, rest
        return None

    def _serve_exchange(
        self, exchange: Exchange, msg: Received, line: bytes, body: Optional[bytes]
    ) -> None:
        """One v2 request served on its own thread over the stream port."""
        try:
            if body is not None:
                source: px.Source = BytesSource(body)
            else:
                assert self._proxy is not None
                source = RegionSource(msg, self._proxy.limits.request_bytes)
            # The line is passed separately; the stream starts after it, as on a socket.
            stream = px.Stream(source)
            self._serve_request(exchange, stream, line)
        finally:
            exchange.release()
            msg.destroy()

    def _refuse(
        self,
        conn: Any,
        service: str,
        pid: int,
        tool: str,
        code: str,
        field: Optional[str] = None,
        reason: Optional[str] = None,
        session: str = "-",
    ) -> None:
        """Answers a refusal through the exchange; a message needs no drain."""
        conn.answer(
            self._refusal_payload(service, pid, tool, code, field, reason, session)
        )

    def _sink(self, conn: Any) -> px.Sink:
        assert self._proxy is not None
        # The send of the answer to the client: a client that stops reading is
        # cut at 120 seconds, or the idle bound if lower, never at the vendor's wait.
        return MachSink(conn, int(self._proxy.limits.client_idle_seconds * 1000))
