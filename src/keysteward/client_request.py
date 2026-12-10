"""The `request` command over the Unix socket: send one proxied request.

A sanctioned program names a service, a method and a path, never a host or a
credential. The broker decides who may ask; the client only carries the answer.
"""

from __future__ import annotations

import json
import socket
import sys
from dataclasses import dataclass
from typing import Callable, Dict, Iterator, List, Mapping, Optional, Tuple

from keysteward import client, config
from keysteward.config import DEFAULT_LIMITS
from keysteward.errors import (
    AnswerEnded,
    ClientError,
    NotRunning,
    NoUsableKey,
    Refused,
    Unreadable,
    say_failure,
    split_error_format,
)
from keysteward.proxy import (
    HEADER_SECONDS,
    MAX_HEADER_LINE,
    WINDOWS_CODES,
    Malformed,
    Refusal,
    Source,
    Stream,
    parse_answer_line,
    read_answer_body,
)

# The old name of the typed client error, kept importable for existing callers.
RequestError = ClientError

__all__ = ["Answer", "request"]

CONNECT_SECONDS = 8.0
WRITE_SECONDS = 30.0
# How long the broker may take to begin an answer: the upstream's total time and a margin.
FIRST_BYTE_SECONDS = DEFAULT_LIMITS.total_seconds + 30
# Between two chunks of a streamed answer: the highest idle bound a broker can be
# set to, and a margin. The client reads no config; the broker answers first.
CHUNK_SECONDS = config.IDLE_CEILING + 30
MAX_BODY = DEFAULT_LIMITS.request_bytes
MAX_REASON = 200

UNREADABLE = "key broker sent an unreadable answer"


@dataclass
class Answer:
    head: Dict[str, object]
    chunks: Iterator[bytes]


class SocketSource:
    """A `proxy.Source` over one connected socket, with a deadline per read."""

    def __init__(self, conn: socket.socket) -> None:
        self._conn = conn

    def read(self, size: int, timeout: float) -> bytes:
        self._conn.settimeout(timeout)
        return self._conn.recv(size)


def _refusal(head: Dict[str, object]) -> ClientError:
    """The typed error for an `ok: false` answer, never quoting a value."""
    code = head.get("code")
    if not isinstance(code, str) or code not in WINDOWS_CODES:
        return Unreadable(UNREADABLE)
    if code in ("not-loaded", "expired"):
        return NoUsableKey(
            f"key broker holds no usable key ({code}); {client.START_HINT}", code
        )
    reason = head.get("reason")
    extra = (
        f": {reason}"
        if isinstance(reason, str)
        and len(reason) <= MAX_REASON
        and all(" " <= c <= "~" for c in reason)
        else ""
    )
    return Refused(f"key broker refused the request ({code}){extra}", code)


def send(
    service: str,
    method: str,
    path: str,
    headers: Optional[Mapping[str, str]] = None,
    body: bytes = b"",
) -> Answer:
    """Sends one request through the broker; returns the head and the body chunks.

    Reading the chunks to the end raises `RequestError` if the broker ended the
    answer with an error.
    """
    limit = MAX_BODY
    if len(body) > limit:
        raise ClientError(f"the request body is over the limit of {limit} bytes")
    sent_headers = dict(headers or {})
    if len({str(n).lower() for n in sent_headers}) != len(sent_headers):
        raise ClientError("a header name is repeated")
    line = (
        json.dumps(
            {
                "v": 2,
                "op": "request",
                "service": service,
                "method": method,
                "path": path,
                "headers": sent_headers,
                "body_len": len(body),
            }
        )
        + "\n"
    ).encode()
    if config.PLATFORM == "darwin":
        from keysteward import client_mach

        try:
            source = client_mach.open_request(line, body)
        except ClientError:
            raise
        except RuntimeError as exc:
            raise ClientError(str(exc)) from None
        try:
            return _answer(source, source.close)
        except BaseException:
            # As on the socket path: no way out leaves the two ports open.
            source.close()
            raise
    try:
        socket_path = client.socket_path()
    except RuntimeError as exc:
        raise ClientError(str(exc)) from None
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        conn.settimeout(CONNECT_SECONDS)
        conn.connect(socket_path)
    except OSError:
        conn.close()
        raise NotRunning(client.START_HINT) from None
    try:
        conn.settimeout(WRITE_SECONDS)
        conn.sendall(line + body)
    except OSError:
        pass  # the broker may have refused before reading; go on to the answer
    try:
        return _answer(SocketSource(conn), conn.close)
    except BaseException:
        conn.close()
        raise


# The contract name of `send`: the same function, under the stable API name.
request = send


def _answer(source: Source, close: Callable[[], None]) -> Answer:
    """The validated answer head; the chunks keep the source open until read."""
    stream = Stream(source)
    try:
        head = parse_answer_line(
            stream.read_line(MAX_HEADER_LINE, HEADER_SECONDS, FIRST_BYTE_SECONDS)
        )
    except (Malformed, RecursionError, ValueError, OSError, TimeoutError):
        close()
        raise Unreadable(UNREADABLE) from None
    if head.get("ok") is not True:
        error = _refusal(head)
        close()
        raise error
    status, answered = head.get("status"), head.get("headers", {})
    if (
        isinstance(status, bool)
        or not isinstance(status, int)
        or not 100 <= status <= 599
        or not isinstance(answered, dict)
    ):
        close()
        raise Unreadable(UNREADABLE)
    return Answer(head, _chunks(close, stream))


def _chunks(close: Callable[[], None], stream: Stream) -> Iterator[bytes]:
    try:
        yield from read_answer_body(
            stream, DEFAULT_LIMITS.response_bytes, CHUNK_SECONDS
        )
    except Malformed:
        raise Unreadable(UNREADABLE) from None
    except Refusal as exc:
        raise AnswerEnded(
            f"key broker ended the answer ({exc.code})", exc.code
        ) from None
    except (OSError, TimeoutError):
        raise Unreadable(UNREADABLE) from None
    finally:
        close()


def _usage(prog: str) -> str:
    head = f"usage: {prog} <SERVICE> <METHOD> <PATH> [--header NAME:VALUE]..."
    return f"{head}\n       {prog} --mode <SERVICE>"


USAGE = _usage("key-broker-request")


def mode(service: str) -> str:
    """`proxy` or `get`, from the config alone; no socket is opened."""
    from keysteward.errors import BrokerError

    try:
        loaded = config.load_config(config.config_path(None))
    except BrokerError as exc:
        raise RuntimeError(f"key-broker: {exc}") from None
    for names, kind in ((loaded.proxies, "proxy"), (loaded.get_services, "get")):
        if service in names:
            return kind
    raise RuntimeError(
        f"key-broker: {service} is in neither proxy nor get_services of the config"
    )


def _say(text: str, code: int) -> int:
    print(text, file=sys.stderr)
    return code


def _header_args(
    argv: List[str],
) -> Optional[Tuple[str, str, str, Dict[str, str]]]:
    positional: List[str] = []
    headers: Dict[str, str] = {}
    index = 0
    while index < len(argv):
        word = argv[index]
        if word == "--header":
            text = argv[index + 1] if index + 1 < len(argv) else ""
            name, sep, value = text.partition(":")
            if not sep:
                return None
            name, value = name.strip(), value.strip()
            if any(seen.lower() == name.lower() for seen in headers):
                raise RequestError("a header name is repeated")
            headers[name] = value
            index += 2
        elif word.startswith("-"):
            return None
        else:
            positional.append(word)
            index += 1
    if len(positional) != 3:
        return None
    return positional[0], positional[1], positional[2], headers


def main(argv: List[str], prog: str = "key-broker-request") -> int:
    split = split_error_format(argv)
    if split is None:
        return _say(_usage(prog), 2)
    argv, use_json = split

    def fail(
        kind: str, exit_code: int, message: str, code: Optional[str] = None
    ) -> int:
        say_failure(kind, exit_code, message, code, use_json=use_json)
        return exit_code

    if config.PLATFORM == "win32":
        return fail("unavailable", 15, client.REQUEST_REFUSED)
    usage = _usage(prog)
    if argv[:1] == ["--mode"]:
        if len(argv) != 2:
            return fail("usage", 2, usage)
        try:
            sys.stdout.buffer.write((mode(argv[1]) + "\n").encode())
            return 0
        except RuntimeError as exc:
            return fail("failed", 1, str(exc))
    try:
        parsed = _header_args(argv)
    except RequestError as exc:
        return fail(exc.kind, exc.exit_code, exc.message, exc.code)
    if parsed is None:
        return fail("usage", 2, usage)
    service, method, path, headers = parsed
    body = b"" if sys.stdin.isatty() else sys.stdin.buffer.read(MAX_BODY + 1) or b""
    try:
        answer = send(service, method, path, headers, body)
    except RequestError as exc:
        return fail(exc.kind, exc.exit_code, exc.message, exc.code)
    try:
        out = sys.stdout.buffer
        out.write((json.dumps(answer.head) + "\n").encode())
        out.flush()
        for chunk in answer.chunks:
            out.write(chunk)
            out.flush()
    except RequestError as exc:
        return fail(exc.kind, exc.exit_code, exc.message, exc.code)
    except BrokenPipeError:
        return 1
    return 0


def console_main() -> None:
    if sys.argv[1:] in (["--help"], ["-h"]):
        print(_usage("key-broker-request"))
        sys.exit(0)
    sys.exit(main(sys.argv[1:]))
