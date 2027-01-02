"""Proxy admission on the Unix socket: the cap and the bound bite before the body."""

import json
import socket
import sys
import threading
import time

import pytest

from keysteward import server as kserver
from test_broker import SENTINEL
from test_unix_proxy import (  # noqa: F401
    ask_raw,
    ask_v2,
    v2_line,
)
from test_win_proxy import decode
from winfakes import FakeUpstream, FakeUpstreamResponse

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix socket")


def wait_for(predicate, seconds):
    """Poll `predicate` every 0.02 s and return its last value."""
    deadline = time.monotonic() + seconds
    while True:
        value = predicate()
        if value or time.monotonic() >= deadline:
            return value
        time.sleep(0.02)


def open_header_only(setup, sockets):
    """One connection that sends a v2 header line and keeps the socket open."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(10)
    sock.connect(setup.path)
    sock.sendall(v2_line(body_len=10))
    sockets.append(sock)


def test_a_tool_at_its_slot_cap_is_refused_before_its_body_is_read(make):
    setup = make()
    sockets = []
    try:
        for _ in range(4):
            open_header_only(setup, sockets)
        wait_for(lambda: setup.server._proxy._slots._held.get("tool") == 4, 5)
        open_header_only(setup, sockets)
        sockets[-1].settimeout(3)
        data = b""
        try:
            while not data.endswith(b"\n"):
                chunk = sockets[-1].recv(4096)
                if not chunk:
                    break
                data += chunk
        except socket.timeout:
            pass
        try:
            head = json.loads(data.split(b"\n", 1)[0])
        except ValueError:
            head = None
        named = {"ok": False, "code": "limit", "reason": "program-connections"}
        assert head == named, (
            "the fifth connection of one tool was not refused while four held"
            f" their body phase: got {head!r}"
        )
        assert wait_for(
            lambda: any(
                "tool=tool" in line and "result=limit" in line for line in setup.lines
            ),
            5,
        ), "no audit line recorded the refusal of the fifth connection"
        got = json.loads(ask_raw(setup, b'{"v": 1, "service": "gamma"}\n'))
        assert got == {"ok": True, "value": SENTINEL + "-gamma"}, (
            f"a get stopped being answered after the refusal: got {got!r}"
        )
    finally:
        for sock in sockets:
            sock.close()


def test_a_connection_past_the_handler_bound_is_audited(make, monkeypatch):
    monkeypatch.setattr(kserver, "MAX_CONCURRENT_HANDLERS", 2)
    setup = make()
    sockets = []
    try:
        for _ in range(2):
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect(setup.path)
            sockets.append(sock)
        time.sleep(0.3)
        third = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        third.settimeout(10)
        third.connect(setup.path)
        sockets.append(third)
        line = wait_for(
            lambda: next(
                (
                    item
                    for item in setup.lines
                    if "result=limit" in item and "why=handlers" in item
                ),
                None,
            ),
            3,
        )
        assert line is not None, (
            "a connection dropped past the handler bound left no audit line"
        )
    finally:
        for sock in sockets:
            sock.close()


class StopOnConnect(FakeUpstream):
    """A connector that stops the server while it is connecting upstream."""

    server = None

    def __call__(self, proxy, address, limits):  # type: ignore[no-untyped-def]
        threading.Thread(target=self.server.stop, daemon=True).start()
        wait_for(lambda: self.server._stopping, 5)
        return super().__call__(proxy, address, limits)


def test_a_stop_during_the_upstream_connect_sends_no_key(make):
    upstream = StopOnConnect(FakeUpstreamResponse(200, [], [b"hello"]))
    setup = make(upstream=upstream)
    upstream.server = setup.server
    raw = ask_v2(setup, body=b"{}")
    assert upstream.sent == [], "the key went upstream after the stop began"
    head = decode(raw)[0] if raw else None
    assert head == {"ok": False, "code": "expired"}, (
        f"the answer was not expired: {head!r}"
    )
    assert any(
        "service=alpha" in line and "result=expired" in line for line in setup.lines
    ), "no audit line recorded the expired request for alpha"
    assert SENTINEL.encode() not in raw
    assert all(SENTINEL not in line for line in setup.lines)


class CapOnConnect(FakeUpstream):
    """A connector that pushes the elapsed time past the cap while connecting."""

    server = None

    def __call__(self, proxy, address, limits):  # type: ignore[no-untyped-def]
        self.server._elapsed = lambda: 10**6
        return super().__call__(proxy, address, limits)


def test_the_cap_passing_during_the_upstream_connect_sends_no_key(make):
    upstream = CapOnConnect(FakeUpstreamResponse(200, [], [b"hello"]))
    setup = make(upstream=upstream)
    upstream.server = setup.server
    raw = ask_v2(setup, body=b"{}")
    assert upstream.sent == [], "the key went upstream after the cap"
    head = decode(raw)[0] if raw else None
    assert head == {"ok": False, "code": "expired"}, (
        f"the answer was not expired: {head!r}"
    )
    assert any(
        "service=alpha" in line and "result=expired" in line for line in setup.lines
    ), "no audit line recorded the expired request for alpha"
    assert SENTINEL.encode() not in raw
    assert all(SENTINEL not in line for line in setup.lines)
