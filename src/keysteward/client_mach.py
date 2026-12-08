"""The macOS client: one request path over a Mach service, judged by token.

On macOS the daemon serves a Mach service instead of a Unix socket, and the
kernel stamps an audit token on each message. Before any answer is believed,
the token of the answer message is checked against the broker the `start`
command recorded in its pid file: same user, same pid, same program, the
exact argument vector `start` gives the daemon, and the same program read twice
around the argv
read. Importing this module loads no library, so it works on every OS.
"""

from __future__ import annotations

import json
import os
import struct
import subprocess
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple

from keysteward import client, client_request, mach
from keysteward.errors import BrokerError
from keysteward.proxy import END_OF_BODY

UNREADABLE = "key broker sent an unreadable answer"

Check = Callable[[Tuple[int, ...]], Optional[str]]
# An audit token (8 words) -> None when it is the broker, else a reason word.


def broker_record() -> Optional[Dict[str, str]]:
    """The pid file `start` wrote, or None when there is none."""
    from keysteward import cli, config

    return cli.read_pidfile(os.path.join(config.state_dir(), "pid"))


def verify_broker(
    words: Sequence[int],
    record: Optional[Mapping[str, str]],
    inspector: Any,
    uid: int,
) -> Optional[str]:
    """None when the sender is the broker `start` recorded, else one reason word."""
    from keysteward import cli

    if (
        record is None
        or not str(record.get("pid", "")).isdigit()
        or "exe" not in record
    ):
        return "no-record"
    if words[1] != uid or words[3] != uid:
        return "user"
    if words[5] != int(record["pid"]):
        return "pid"
    path = inspector.path_of_token(words)
    if path is None:
        return "path"
    if path != record["exe"]:
        return "program"
    argv = inspector.argv_of(words[5])
    if argv is None or not cli.starts_daemon_argv(argv):
        return "command"
    if inspector.path_of_token(words) != path:
        return "changed"
    return None


def default_check() -> Check:
    """A check built once around this process's own inspector and record."""
    from keysteward.peer.darwin import DarwinInspector

    inspector = DarwinInspector()
    return lambda words: verify_broker(words, broker_record(), inspector, os.getuid())


def session_name() -> str:
    """Which launchd session this process answers to, for the start hint."""
    try:
        done = subprocess.run(
            ["launchctl", "managername"],
            capture_output=True,
            check=True,
            timeout=5,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return "unknown"
    return done.stdout.decode(errors="replace").strip()


class MachSource:
    """A `proxy.Source` over one answer: the head message, then the stream."""

    def __init__(
        self,
        kernel: mach.Mach,
        reply_port: int,
        stream_port: int,
        token: Tuple[int, ...],
        first_wait: float,
    ) -> None:
        self._kernel = kernel
        self._reply_port = reply_port
        self._stream_port = stream_port
        self._token = token
        self._first_wait = first_wait
        self._buffer = bytearray()
        self._done = False
        self._got_head = False
        self._closed = False

    def _piece(self, message: mach.Received, head: bool) -> bytes:
        """The bytes one checked message adds to the answer, or an error."""
        try:
            if head:
                expected: Tuple[int, ...] = (mach.MSG_ANSWER,)
            else:
                expected = (mach.MSG_CHUNK, mach.MSG_END)
            body = message.body()
            if (
                message.token != self._token
                or message.msg_id not in expected
                or body is None
            ):
                raise OSError("the answer is not from the broker that was checked")
            if head:
                return body
            if message.msg_id == mach.MSG_CHUNK:
                return struct.pack(">I", len(body)) + body
            self._done = True
            return END_OF_BODY + body
        finally:
            message.destroy()

    def _one(self, port: int, timeout_ms: int, head: bool) -> bytes:
        """One received message as answer bytes, with the timeout rules."""
        got = self._kernel.receive(port, timeout_ms)
        if isinstance(got, int):
            if got == mach.KR_RCV_TIMED_OUT:
                raise TimeoutError("no answer within the wait")
            raise OSError(f"the macOS request path failed (kr {got:#x})")
        return self._piece(got, head)

    def read(self, size: int, timeout: float) -> bytes:
        """At most `size` bytes of the answer, or b\"\" after the end."""
        if not self._buffer and not self._done:
            if self._got_head:
                port = self._stream_port
                timeout_ms = max(1, int(timeout * 1000))
                self._buffer += self._one(port, timeout_ms, False)
            else:
                self._got_head = True
                port = self._reply_port
                timeout_ms = int(self._first_wait * 1000)
                self._buffer += self._one(port, timeout_ms, True)
        if self._done and not self._buffer:
            return b""
        out = bytes(self._buffer[:size])
        del self._buffer[:size]
        return out

    def close(self) -> None:
        """Give both ports back; safe to call twice."""
        if self._closed:
            return
        self._closed = True
        for port in (self._reply_port, self._stream_port):
            if port:
                self._kernel.destroy_port(port)


HELLO_BODY = b'{"v": 3, "op": "hello"}\n'
HELLO_ANSWER = b'{"ok": true, "v": 3}\n'


def _kernel() -> mach.Mach:
    """The kernel, or a RuntimeError the client can show when it is absent."""
    try:
        return mach.Mach()
    except BrokerError as exc:
        raise RuntimeError(str(exc)) from None


def _look_up(kernel: mach.Mach) -> int:
    """The service send right under the client's name, or the start hint.

    The hint keeps its first line byte for byte and names the launchd
    session on a second line, so the reader can start the broker in the
    session this process answers to.
    """
    kr, right = kernel.look_up(mach.service_name(client.socket_path()))
    if kr or not right:
        raise RuntimeError(f"{client.START_HINT}\nsession: {session_name()}")
    return right


def _exchange(
    kernel: mach.Mach,
    service_right: int,
    msg_id: int,
    body: bytes,
    timeout_ms: int,
    *,
    ports: Sequence[Tuple[int, int]] = (),
    ool: Sequence[Any] = (),
) -> int:
    """Send one message from a new send-once reply port, and return it."""
    reply_port = kernel.new_port(5)
    kr = kernel.send(
        mach.Outgoing(
            dest=service_right,
            dest_right=mach.COPY_SEND,
            msg_id=msg_id,
            body=body,
            reply=reply_port,
            reply_right=mach.MAKE_SEND_ONCE,
            ports=ports,
            ool=ool,
        ),
        timeout_ms,
    )
    if kr:
        kernel.destroy_port(reply_port)
        raise RuntimeError(client.START_HINT)
    return reply_port


def _receive_answer(
    kernel: mach.Mach, reply_port: int, seconds: float
) -> mach.Received:
    """The MSG_ANSWER received on the reply port, or the unreadable error."""
    got = kernel.receive(reply_port, max(1, int(seconds * 1000)))
    if not isinstance(got, mach.Received):
        raise RuntimeError(UNREADABLE)
    try:
        # The kernel's send-once note and any other id are not an answer.
        if got.msg_id != mach.MSG_ANSWER:
            raise RuntimeError(UNREADABLE)
    except BaseException:
        got.destroy()
        raise
    return got


def _checked_answer(
    kernel: mach.Mach, reply_port: int, check: Optional[Check]
) -> mach.Received:
    """The answer whose audit token a check accepted, still owned by the caller."""
    answer = _receive_answer(kernel, reply_port, client.TIMEOUT_SECONDS)
    try:
        token = answer.token
        if token is None:
            raise RuntimeError(UNREADABLE)
        reason = (check or default_check())(token)
        if reason:
            raise RuntimeError(
                f"the answer did not come from the key broker ({reason})"
            )
    except BaseException:
        answer.destroy()
        raise
    return answer


def _parse_get_answer(data: bytes) -> str:
    """The value in one answer line, with the refusal texts of `client.fetch`."""
    try:
        reply = json.loads(data)
        if reply.get("ok") is True and isinstance(reply.get("value"), str):
            return str(reply["value"])
        code = reply.get("code")
    except (ValueError, AttributeError):
        raise RuntimeError(UNREADABLE) from None
    if code not in client.CODES:
        raise RuntimeError(UNREADABLE)
    if code in client.RESTART_CODES:
        raise RuntimeError(
            f"key broker holds no usable key ({code}); {client.START_HINT}"
        )
    raise RuntimeError(f"key broker refused the request ({code})")


def fetch(
    service: str,
    *,
    kernel: Optional[mach.Mach] = None,
    check: Optional[Check] = None,
) -> str:
    """One key over the service, judged by the answer's audit token."""
    kernel = kernel if kernel is not None else _kernel()
    service_right = 0
    reply_port = 0
    try:
        service_right = _look_up(kernel)
        reply_port = _exchange(
            kernel,
            service_right,
            mach.MSG_GET,
            json.dumps({"v": 1, "service": service}).encode() + b"\n",
            int(client.TIMEOUT_SECONDS * 1000),
        )
        answer = _checked_answer(kernel, reply_port, check)
        try:
            body = answer.body()
            if body is None:
                raise RuntimeError(UNREADABLE)
            return _parse_get_answer(body)
        finally:
            answer.destroy()
    finally:
        if reply_port:
            kernel.destroy_port(reply_port)
        if service_right:
            kernel.drop_send(service_right)


def open_request(
    line: bytes,
    body: bytes,
    *,
    kernel: Optional[mach.Mach] = None,
    check: Optional[Check] = None,
) -> MachSource:
    """One checked streamed request: the hello first, then the request."""
    kernel = kernel if kernel is not None else _kernel()
    service_right = 0
    hello_reply = 0
    stream_port = 0
    try:
        service_right = _look_up(kernel)
        hello_reply = _exchange(
            kernel,
            service_right,
            mach.MSG_HELLO,
            HELLO_BODY,
            int(client.TIMEOUT_SECONDS * 1000),
        )
        answer = _checked_answer(kernel, hello_reply, check)
        try:
            if answer.body() != HELLO_ANSWER:
                raise RuntimeError(UNREADABLE)
            token = answer.token
        finally:
            answer.destroy()
        assert token is not None
        stream_port = kernel.new_port(mach.STREAM_QUEUE_LIMIT)
        whole = line + body
        inline: bytes = whole
        ool: Tuple[Any, ...] = ()
        if len(whole) > mach.MAX_INLINE_BODY:
            inline, ool = line, (body,)
        try:
            request_reply = _exchange(
                kernel,
                service_right,
                mach.MSG_REQUEST,
                inline,
                int(client_request.WRITE_SECONDS * 1000),
                ports=[(stream_port, mach.MAKE_SEND)],
                ool=ool,
            )
        except BaseException:
            kernel.destroy_port(stream_port)
            raise
    finally:
        if hello_reply:
            kernel.destroy_port(hello_reply)
        if service_right:
            kernel.drop_send(service_right)
    return MachSource(
        kernel,
        request_reply,
        stream_port,
        token,
        client_request.FIRST_BYTE_SECONDS,
    )
