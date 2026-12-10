"""The client contract: ask the broker for one key, as a sanctioned tool.

    key-broker-get <SERVICE>        (also: keysteward get <SERVICE>)

Writes the key to stdout with no newline and exits 0. On any failure it writes
one line to stderr, never a value, and exits non-zero. It refuses to write when
stdout is a terminal, so a key never lands on a scrolling screen. It holds no
key logic: the broker decides who may read what, by the peer check.

The socket is $KEYSTEWARD_SOCKET (fallback name $KEY_BROKER_SOCKET), else the
`socket` field of the broker config at the path the resolver names, else the
default under the resolved family's state folder. A config file that
exists but cannot be opened, read or parsed, or that the broker would refuse as
untrusted (a path or an owner another account controls), is a refusal, never a
reason to try another socket. On macOS the request goes to a Mach service named after the
same socket path; no socket is opened.
"""

from __future__ import annotations

import json
import os
import socket
import sys
from typing import TYPE_CHECKING, List, Mapping, Optional

from keysteward import config, family
from keysteward.config import read_config_file
from keysteward.errors import (
    BrokerError,
    ClientError,
    NoConfigFile,
    NotRunning,
    NoUsableKey,
    Refused,
    Unavailable,
    Unreadable,
    say_failure,
    split_error_format,
)

if TYPE_CHECKING:
    from keysteward.client_windows import Answer
    from keysteward.winapi import Win32

# What `get` says on Windows, where the service sends the request for you.
PROXY_ONLY = (
    "keysteward on Windows does not hand out keys; it sends your request for you, "
    "see keysteward.client.request"
)

# What `request` says on Windows in this release, where no service serves the pipe.
REQUEST_REFUSED = (
    "keysteward on Windows does not send requests in this release; "
    "no service serves the pipe yet"
)

TIMEOUT_SECONDS = 8
START_HINT = "key broker is not running; start it in a terminal with key-broker-start"
UNREADABLE = "key broker sent an unreadable answer"
TERMINAL_LINE = "refusing to print a key to a terminal"
CODES = (
    "unknown-service",
    "not-loaded",
    "peer-refused",
    "proxy-only",
    "rate-limited",
    "expired",
    "malformed",
)
# Codes that mean no broker holds a usable key, so the start command helps.
RESTART_CODES = ("not-loaded", "expired")

__all__ = ["fetch"]


def _error_for_code(code: object) -> ClientError:
    """The typed error for one broker answer code, or an unreadable answer."""
    if code in RESTART_CODES:
        return NoUsableKey(
            f"key broker holds no usable key ({code}); {START_HINT}", str(code)
        )
    if isinstance(code, str) and code in CODES:
        return Refused(f"key broker refused the request ({code})", code)
    return Unreadable(UNREADABLE)


def socket_path() -> str:
    on_windows = config.PLATFORM == "win32"
    chosen = family.variable("socket", os.environ)
    if chosen is not None:
        # The message names the variable that supplied the value.
        return (
            config.pipe_name(chosen.value, chosen.name or "KEYSTEWARD_SOCKET")
            if on_windows
            else chosen.value
        )
    config_file = family.resolve(os.environ, config.PLATFORM).config.value
    try:
        if on_windows:
            configured = read_config_file(config_file).get("socket")
        else:
            # The broker's own rule: a config another account can write is not obeyed.
            configured = config.read_trusted_config(config_file).get("socket")
    except (FileNotFoundError, NoConfigFile):
        configured = None
    except BrokerError as exc:
        raise RuntimeError(f"key broker config unusable: {exc}") from None
    if isinstance(configured, str):
        return config.pipe_name(configured, "socket") if on_windows else configured
    return config.default_socket_path()


def fetch(service: str) -> str:
    """The key, or an Exception whose text is the one stderr line."""
    if config.PLATFORM == "darwin":
        from keysteward import client_mach

        return client_mach.fetch(service)
    request = json.dumps({"v": 1, "service": service}).encode() + b"\n"
    path = socket_path()
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(TIMEOUT_SECONDS)
            conn.connect(path)
            conn.sendall(request)
            data = b""
            while not data.endswith(b"\n"):
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
    except OSError:
        raise NotRunning(START_HINT) from None
    try:
        reply = json.loads(data)
        if reply.get("ok") is True and isinstance(reply.get("value"), str):
            return str(reply["value"])
        code = reply.get("code")
    except (ValueError, AttributeError):
        raise Unreadable(UNREADABLE) from None
    raise _error_for_code(code)


def request(
    service: str,
    method: str,
    path: str,
    headers: Optional[Mapping[str, str]] = None,
    body: bytes = b"",
    *,
    win: "Optional[Win32]" = None,
) -> "Answer":
    """Sends one request through the Windows service: the status, headers and body chunks.

    A sanctioned program names a service and a path, never a host, a credential or
    an authorization header. The service never hands a key out on this transport. In this release it
    refuses on Windows before the pipe is opened: nothing legitimate serves the pipe,
    and opening it at impersonation level would let a local squatter take the token.
    """
    if config.PLATFORM == "win32":
        raise Unavailable(REQUEST_REFUSED)
    from keysteward.client_windows import request as send

    return send(service, method, path, headers, body, win=win)


def main(argv: List[str], prog: str = "key-broker-get") -> int:
    parsed = split_error_format(argv)
    if parsed is None:
        say_failure("usage", 2, f"usage: {prog} <SERVICE>")
        return 2
    argv, use_json = parsed
    if len(argv) != 1:
        say_failure("usage", 2, f"usage: {prog} <SERVICE>", use_json=use_json)
        return 2
    if config.PLATFORM == "win32":
        say_failure("unavailable", 15, PROXY_ONLY, use_json=use_json)
        return 15
    if sys.stdout.isatty():
        say_failure("terminal", 2, TERMINAL_LINE, use_json=use_json)
        return 2
    try:
        value = fetch(argv[0])
    except ClientError as exc:
        say_failure(exc.kind, exc.exit_code, exc.message, exc.code, use_json=use_json)
        return exc.exit_code
    except RuntimeError as exc:
        say_failure("failed", 1, str(exc), use_json=use_json)
        return 1
    sys.stdout.write(value)
    sys.stdout.flush()
    return 0


def console_main() -> None:
    if sys.argv[1:] in (["--help"], ["-h"]):
        print("usage: key-broker-get <SERVICE>")
        sys.exit(0)
    sys.exit(main(sys.argv[1:]))
