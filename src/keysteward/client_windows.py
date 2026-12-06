"""The reference client on Windows: one request over the pipe, and the control verbs.

A sanctioned program calls `request(service, method, path, headers, body)`. It names
a service and a path and never a host, a port, a scheme or a credential. The pipe
is opened for exactly the three rights the service grants, and the client checks
that the account that created the pipe is the service before it sends anything.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Dict, Iterator, Mapping, Optional

from keysteward.client import socket_path
from keysteward.config import DEFAULT_LIMITS
from keysteward.proxy_windows import (
    HEADER_SECONDS,
    MAX_HEADER_LINE,
    WINDOWS_CODES,
    Malformed,
    Refusal,
    Stream,
    parse_answer_line,
    read_answer_body,
)
from keysteward.winapi import PipeClient, Win32, real_win32, service_sid

CONNECT_SECONDS = 8.0
WRITE_SECONDS = 30.0
# How long the service may take to begin an answer: the upstream's total time and a margin.
FIRST_BYTE_SECONDS = DEFAULT_LIMITS.total_seconds + 30
# Between two chunks of a streamed answer: the upstream's idle limit and a margin.
CHUNK_SECONDS = DEFAULT_LIMITS.idle_seconds + 30
# A load waits for a person to approve a prompt.
LOAD_SECONDS = 330.0
# The service takes load and stop only from the installed `keysteward` entry, so the
# hints name it and not the key-broker-* names, which it refuses.
START_HINT = "key broker is not running; start it in a terminal with keysteward start"
LOAD_HINT = "load it in a terminal with keysteward start"


class RequestError(RuntimeError):
    """A refusal or a broken answer. The message is one line and never a value."""

    def __init__(self, message: str, code: str = "") -> None:
        super().__init__(message)
        self.code = code


@dataclass
class Answer:
    status: int
    headers: Dict[str, str]
    chunks: Iterator[bytes]


def _open(win: Win32) -> PipeClient:
    try:
        pipe = win.open_pipe(socket_path(), CONNECT_SECONDS)
    except OSError:
        raise RequestError(START_HINT) from None
    if pipe.server_owner_sid() != service_sid():
        pipe.close()
        raise RequestError("the pipe is not served by the keysteward service")
    return pipe


def _send(pipe: PipeClient, header: Mapping[str, object], body: bytes = b"") -> None:
    data = json.dumps(header).encode() + b"\n" + body
    try:
        pipe.write(data, WRITE_SECONDS)
    except OSError:
        raise RequestError(START_HINT) from None


def _read_head(stream: Stream, first_byte: float) -> Dict[str, object]:
    try:
        head = parse_answer_line(
            stream.read_line(MAX_HEADER_LINE, HEADER_SECONDS, first_byte)
        )
    except Malformed as exc:
        raise RequestError(f"key broker sent an unreadable answer: {exc}") from None
    if head.get("ok") is not True:
        code = head.get("code")
        if code not in WINDOWS_CODES:
            raise RequestError("key broker sent an unreadable answer")
        reason = head.get("reason")
        extra = f": {reason}" if isinstance(reason, str) else ""
        if code in ("not-loaded", "expired"):
            raise RequestError(
                f"key broker holds no usable key ({code}){extra}; {LOAD_HINT}",
                str(code),
            )
        raise RequestError(f"key broker refused the request ({code}){extra}", str(code))
    return head


def control(verb: str, win: Optional[Win32] = None) -> Dict[str, object]:
    """`load`, `stop` or `status`: the answer as the service sent it."""
    pipe = _open(win or real_win32())
    try:
        _send(pipe, {"v": 1, "op": verb})
        wait = LOAD_SECONDS if verb == "load" else CONNECT_SECONDS
        return _read_head(Stream(pipe), wait)
    finally:
        pipe.close()


def request(
    service: str,
    method: str,
    path: str,
    headers: Optional[Mapping[str, str]] = None,
    body: bytes = b"",
    *,
    win: Optional[Win32] = None,
) -> Answer:
    """Sends one request through the service; returns the status, headers and body chunks.

    The body arrives as an iterator, so a streamed answer is delivered while the
    upstream is still producing it. Reading it to the end raises `RequestError` if
    the service ended the answer with an error.
    """
    pipe = _open(win or real_win32())
    try:
        _send(
            pipe,
            {
                "v": 1,
                "op": "request",
                "service": service,
                "method": method,
                "path": path,
                "headers": dict(headers or {}),
                "body_len": len(body),
            },
            body,
        )
        stream = Stream(pipe)
        head = _read_head(stream, FIRST_BYTE_SECONDS)
        status = head.get("status")
        answered = head.get("headers", {})
        if (
            isinstance(status, bool)
            or not isinstance(status, int)
            or not 100 <= status <= 599
            or not isinstance(answered, dict)
        ):
            raise RequestError("key broker sent an unreadable answer")
    except BaseException:
        pipe.close()
        raise
    return Answer(
        status, {str(k): str(v) for k, v in answered.items()}, _body(pipe, stream)
    )


def _body(pipe: PipeClient, stream: Stream) -> Iterator[bytes]:
    try:
        yield from read_answer_body(
            stream, DEFAULT_LIMITS.response_bytes, CHUNK_SECONDS
        )
    except Malformed as exc:
        raise RequestError(f"key broker sent an unreadable answer: {exc}") from None
    except Refusal as exc:
        raise RequestError(
            f"key broker ended the answer ({exc.code})", exc.code
        ) from None
    finally:
        pipe.close()
