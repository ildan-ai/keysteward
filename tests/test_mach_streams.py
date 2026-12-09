"""A long answer crosses the service whole, and a stalled or gone client gives everything back."""

import hashlib
import sys
import time
from typing import Any

import pytest

from keysteward import client_mach
from mach_support import RawClient, run_sender  # noqa: F401
from test_unix_proxy import v2_line
from test_win_proxy import decode
from winfakes import FakeUpstream, FakeUpstreamResponse  # noqa: F401

mac_only = pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")
pytestmark = [mac_only]

CHUNK = 64 * 1024
CHUNKS = 2048
HEADERS = [("Content-Type", "application/octet-stream")]


@pytest.fixture
def instance(short_dir, monkeypatch):
    path = str(short_dir / "x" / "b.sock")
    monkeypatch.setenv("KEY_BROKER_SOCKET", path)
    return path


def pattern(index: int) -> bytes:
    """One 64 KiB chunk whose bytes repeat a pattern that shifts per chunk."""
    unit = bytes((index * 7 + step) % 251 for step in range(256))
    return unit * (CHUNK // len(unit))


def quick_idle(monkeypatch: Any) -> None:
    """The sink's stream send wait becomes 300 ms for this test alone."""
    from keysteward import server_mach

    built = server_mach.MachSink.__init__

    def fast(self: Any, exchange: Any, idle_ms: int) -> None:
        built(self, exchange, 300)

    monkeypatch.setattr(server_mach.MachSink, "__init__", fast)


def long_upstream() -> FakeUpstream:
    response = FakeUpstreamResponse(200, HEADERS, [pattern(i) for i in range(CHUNKS)])
    return FakeUpstream(response)


def live_handlers(setup: Any) -> int:
    """The handlers the server still holds, counted as server_mach keeps them."""
    with setup.server._lock:
        return sum(1 for thread in setup.server._handlers if thread.is_alive())


def wait_for_no_handlers(setup: Any) -> None:
    deadline = time.monotonic() + 10.0
    while live_handlers(setup) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert live_handlers(setup) == 0


def test_a_128_mib_answer_arrives_with_the_same_digest(mach_setup, instance):
    chunks = [pattern(index) for index in range(CHUNKS)]
    digest = hashlib.sha256(b"".join(chunks)).hexdigest()
    setup = mach_setup(path=instance, upstream=long_upstream())
    try:
        source = client_mach.open_request(
            v2_line(b"{}"), b"{}", check=lambda words: None
        )
        try:
            data = bytearray()
            while True:
                piece = source.read(CHUNK, 5.0)
                if not piece:
                    break
                data += piece
        finally:
            source.close()
    finally:
        setup.stop()
    head, body, trailer = decode(bytes(data))
    assert head["ok"] is True
    assert head["stream"] is True
    assert trailer == {"result": "ok"}
    assert hashlib.sha256(body).hexdigest() == digest


def test_a_client_that_stops_reading_is_dropped_and_the_slot_returns(
    mach_setup,
    instance,
    monkeypatch,
):
    quick_idle(monkeypatch)
    setup = mach_setup(path=instance, upstream=long_upstream())
    source = client_mach.open_request(v2_line(b"{}"), b"{}", check=lambda words: None)
    try:
        source.read(CHUNK, 5.0)
        for _ in range(3):
            source.read(CHUNK, 5.0)
        time.sleep(1.0)
        wait_for_no_handlers(setup)
    finally:
        source.close()
    client = RawClient(setup)
    try:
        assert client.hello() == {"ok": True, "v": 3}
    finally:
        client.close()


CHILD = """
import json, os
os.environ["KEY_BROKER_SOCKET"] = sys.argv[2]
from keysteward import client_mach
line = json.dumps({
    "v": 2, "op": "request", "service": "alpha", "method": "POST",
    "path": "/v1/things", "headers": {"Content-Type": "application/json"},
    "body_len": 2,
}).encode() + b"\\n"
source = client_mach.open_request(line, b"{}", check=lambda words: None)
source.read(65536, 5.0)
os._exit(0)
"""


def test_a_client_that_exits_mid_stream_leaves_nothing_behind(
    mach_setup,
    monkeypatch,
):
    quick_idle(monkeypatch)
    setup = mach_setup(upstream=long_upstream())
    before = setup.server.mach.port_name_count()
    child = run_sender(setup.server.name, CHILD, setup.path)
    assert child.returncode == 0, child.stderr
    wait_for_no_handlers(setup)
    assert abs(setup.server.mach.port_name_count() - before) <= 2


def test_a_request_body_over_the_inline_bound_reaches_the_upstream_whole(
    mach_setup,
    instance,
):
    body = bytes(index % 251 for index in range(200_000))
    upstream = FakeUpstream(FakeUpstreamResponse(200, HEADERS, [b"ok"]))
    setup = mach_setup(path=instance, upstream=upstream)
    try:
        source = client_mach.open_request(v2_line(body), body, check=lambda words: None)
        try:
            data = bytearray()
            while True:
                piece = source.read(CHUNK, 5.0)
                if not piece:
                    break
                data += piece
        finally:
            source.close()
    finally:
        setup.stop()
    head, body_back, trailer = decode(bytes(data))
    assert head["ok"] is True
    assert len(upstream.sent) == 1
    assert upstream.sent[0][3] == body
    assert body_back == b"ok"
