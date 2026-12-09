"""The client contract: ask the broker for one key, as a sanctioned tool.

    key-broker-get <SERVICE>        (also: keysteward get <SERVICE>)

Writes the key to stdout with no newline and exits 0. On any failure it writes
one line to stderr, never a value, and exits non-zero. It refuses to write when
stdout is a terminal, so a key never lands on a scrolling screen. It holds no
key logic: the broker decides who may read what, by the peer check.

The socket is $KEY_BROKER_SOCKET, else the `socket` field of the broker config
($KEY_BROKER_CONFIG or $XDG_CONFIG_HOME/key-broker/config.toml), else the
default under $XDG_STATE_HOME/key-broker/run/broker.sock. A config file that
exists but cannot be opened, read or parsed is a refusal, never a reason to
try another socket. On macOS the request goes to a Mach service named after the
same socket path; no socket is opened.
"""

from __future__ import annotations

import json
import os
import socket
import sys
from typing import TYPE_CHECKING, List, Mapping, Optional

from keysteward import config
from keysteward.config import default_socket_path, read_config_file
from keysteward.errors import BrokerError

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


def socket_path() -> str:
    on_windows = config.PLATFORM == "win32"
    explicit = os.environ.get("KEY_BROKER_SOCKET")
    if explicit:
        return (
            config.pipe_name(explicit, "KEY_BROKER_SOCKET") if on_windows else explicit
        )
    config_file = os.environ.get("KEY_BROKER_CONFIG") or (
        config.config_path(None)
        if on_windows
        else os.path.join(
            os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"),
            "key-broker",
            "config.toml",
        )
    )
    try:
        configured = read_config_file(config_file).get("socket")
    except FileNotFoundError:
        configured = None
    except BrokerError as exc:
        raise RuntimeError(f"key broker config unusable: {exc}") from None
    if isinstance(configured, str):
        return config.pipe_name(configured, "socket") if on_windows else configured
    return default_socket_path()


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
        raise RuntimeError(START_HINT) from None
    try:
        reply = json.loads(data)
        if reply.get("ok") is True and isinstance(reply.get("value"), str):
            return str(reply["value"])
        code = reply.get("code")
    except (ValueError, AttributeError):
        raise RuntimeError("key broker sent an unreadable answer") from None
    if code not in CODES:
        raise RuntimeError("key broker sent an unreadable answer")
    if code in RESTART_CODES:
        raise RuntimeError(f"key broker holds no usable key ({code}); {START_HINT}")
    raise RuntimeError(f"key broker refused the request ({code})")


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
        raise RuntimeError(REQUEST_REFUSED)
    from keysteward.client_windows import request as send

    return send(service, method, path, headers, body, win=win)


def main(argv: List[str], prog: str = "key-broker-get") -> int:
    if len(argv) != 1:
        print(f"usage: {prog} <SERVICE>", file=sys.stderr)
        return 2
    if config.PLATFORM == "win32":
        print(PROXY_ONLY, file=sys.stderr)
        return 1
    if sys.stdout.isatty():
        print("refusing to print a key to a terminal", file=sys.stderr)
        return 2
    try:
        value = fetch(argv[0])
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    sys.stdout.write(value)
    sys.stdout.flush()
    return 0


def console_main() -> None:
    if sys.argv[1:] in (["--help"], ["-h"]):
        print("usage: key-broker-get <SERVICE>")
        sys.exit(0)
    sys.exit(main(sys.argv[1:]))
