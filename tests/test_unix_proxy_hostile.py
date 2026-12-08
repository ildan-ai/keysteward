"""Hostile and failing v2 requests on the Unix socket: bounded, closed, alive."""

import socket
import sys
import time

import pytest

from keysteward import proxy as px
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
MALFORMED = b'{"ok": false, "code": "malformed"}\n'


def hostile_cases():
    """(id, bytes) pairs: each must be answered malformed, no upstream call."""
    deep = b"[" * 1000 + b"]" * 1000
    headers_deep = (
        b'{"v": 2, "op": "request", "service": "alpha", "method": "POST",'
        b' "path": "/p", "headers": ' + b"[" * 1000 + b"]" * 1000 + b', "body_len": 0}'
    )
    return [
        ("line-17000-bytes", b"x" * 17000 + b"\n"),
        ("unterminated-then-half-close", b"x" * 200),
        ("headers-1000-deep", headers_deep + b"\n"),
        ("top-level-1000-deep", deep + b"\n"),
        ("33-headers", v2_line(headers={f"h{i:02d}": "v" for i in range(33)})),
        ("name-65-characters", v2_line(headers={"n" * 65: "v"})),
        ("value-8193-characters", v2_line(headers={"n": "v" * 8193})),
        ("body-len-16mib-plus-1", v2_line(body_len=16 * 1024 * 1024 + 1)),
        ("v2-without-an-op", b'{"v": 2, "service": "alpha"}\n'),
        ("v2-with-an-extra-key", v2_line(x=1)),
    ]


@pytest.mark.parametrize(
    "name,payload", hostile_cases(), ids=[name for name, _ in hostile_cases()]
)
def test_a_hostile_v2_line_is_malformed_and_the_next_request_is_answered(
    make, name, payload
):
    setup = make()
    assert ask_raw(setup, payload) == MALFORMED
    assert setup.upstream.connects == []
    head, _, _ = decode(ask_v2(setup, body=b"{}"))
    assert head["ok"] is True


def test_an_unexpected_exception_closes_without_an_answer_and_leaks_nothing(make):
    calls = []

    def connector(proxy, address, limits):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("boom " + SENTINEL)
        return FakeUpstream(FakeUpstreamResponse(200, [], [b"fine"]))

    setup = make(upstream=connector)
    assert ask_v2(setup, body=b"{}") == b""
    assert "internal error in a request (RuntimeError)" in "\n".join(setup.lines)
    head, _, _ = decode(ask_v2(setup, body=b"{}"))
    assert head["ok"] is True
    spilled = repr(setup.lines)
    assert "boom" not in spilled and SENTINEL not in spilled


def test_handler_refusals_are_suppressed_past_the_per_minute_bound(make):
    setup = make()
    total = kserver.REFUSALS_PER_MINUTE + 10
    for _ in range(total):
        ask_v2(setup, method="FETCH")
    logged = sum(1 for line in setup.lines if "result=malformed" in line)
    assert logged < total
    assert any("audit suppressed" in line for line in setup.lines)


def test_the_write_deadline_cuts_off_a_client_that_stops_reading(make, monkeypatch):
    monkeypatch.setattr(px, "WRITE_SECONDS", 0.3)
    chunk = b"x" * px.RELAY_CHUNK
    setup = make(
        upstream=FakeUpstream(
            FakeUpstreamResponse(200, [("Content-Type", "text/plain")], [chunk] * 128)
        )
    )
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
        sock.settimeout(10)
        sock.connect(setup.path)
        sock.sendall(v2_line(b"{}") + b"{}")
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if any("result=limit" in line for line in setup.lines):
                break
            time.sleep(0.05)
    assert any("result=limit" in line for line in setup.lines)
    assert setup.upstream.closed >= 1
