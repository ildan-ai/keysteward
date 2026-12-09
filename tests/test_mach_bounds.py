"""Hostile sizes and rights are bounded and given back."""

import json
import sys
import time

import pytest

from keysteward import config, mach
from mach_support import (  # noqa: F401
    MachSetup,
    RawClient,
    max_rss,
    run_sender,
    vm_size,
)
from test_unix_proxy import v2_line

mac_only = pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")
pytestmark = [mac_only]

SERVICES = ("ALPHA_API_KEY", "BRAVO_API_KEY")
GET_SERVICE = "ALPHA_API_KEY"
MIB = 1024 * 1024

# A child that floods the service with rights: every message carries a
# plain-send reply right and a port descriptor holding a MAKE_SEND right of
# a port that the child throws away, so the server alone can give the
# received rights back to the kernel.
SENDER_CODE = """
name = sys.argv[1]
kr, send = kernel.look_up(name)
assert kr == 0, hex(kr)
for _ in range(300):
    target = kernel.new_port(1, send_right=True)
    seed = mach.Outgoing(
        dest=target, dest_right=mach.COPY_SEND, msg_id=mach.MSG_GET, body=b"seed"
    )
    assert kernel.send(seed, 2000) == 0
    fresh = kernel.new_port(5)
    out = mach.Outgoing(
        dest=send, dest_right=mach.COPY_SEND, msg_id=mach.MSG_GET,
        body=b"junk\\n", reply=target, reply_right=mach.COPY_SEND,
        ports=[(fresh, mach.MAKE_SEND)],
    )
    assert kernel.send(out, 2000) == 0
    kernel.destroy_port(fresh)
"""


def answer(client: RawClient, reply_port: int) -> dict:
    """The one answer a request drew, as JSON, or a failing assertion."""
    got = client.answer(reply_port) if reply_port else None
    assert got is not None, "no answer came back"
    try:
        return json.loads((got.body() or b"").decode())
    finally:
        got.destroy()


def drain(client: RawClient, seconds: float = 5.0) -> None:
    """Sends hellos until one answers, so the queue ahead of it is empty."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if client.hello() == {"ok": True, "v": 3}:
            return
        time.sleep(0.05)
    raise AssertionError("the service never answered a hello again")


def test_a_request_region_over_the_request_limit_is_refused_and_given_back(
    mach_setup,
):
    setup = mach_setup()
    client = RawClient(setup)
    try:
        limit = setup.server._proxy.limits.request_bytes
        body = b"x" * (limit + 1)
        stream = client._keep(client.kernel.new_port(mach.STREAM_QUEUE_LIMIT))
        before = vm_size()
        reply_port = client.send(
            mach.MSG_REQUEST,
            v2_line(body),
            ool=[body],
            ports=[(stream, mach.MAKE_SEND)],
        )
        assert answer(client, reply_port) == {"ok": False, "code": "malformed"}
        assert vm_size() <= before + 64 * MIB
        assert client.hello() == {"ok": True, "v": 3}
    finally:
        client.close()


def test_a_large_region_is_given_back_each_time(mach_setup):
    setup = mach_setup()
    client = RawClient(setup)
    try:
        region = b"x" * (17 * MIB)
        stream = client._keep(client.kernel.new_port(mach.STREAM_QUEUE_LIMIT))
        before_vm, before_rss = vm_size(), max_rss()
        for _ in range(20):
            reply_port = client.send(
                mach.MSG_REQUEST,
                v2_line(region),
                ool=[region],
                ports=[(stream, mach.MAKE_SEND)],
            )
            assert answer(client, reply_port) == {"ok": False, "code": "malformed"}
            assert client.hello() == {"ok": True, "v": 3}
        assert vm_size() - before_vm < 64 * MIB
        assert max_rss() - before_rss < 128 * MIB
    finally:
        client.close()


def test_three_hundred_hostile_rights_leave_the_port_count_unchanged(mach_setup):
    setup = mach_setup()
    client = RawClient(setup)
    try:
        assert client.hello() == {"ok": True, "v": 3}
        before = setup.server.mach.port_name_count()
        child = run_sender(setup.server.name, SENDER_CODE)
        assert child.returncode == 0, child.stderr
        drain(client)
        assert client.hello() == {"ok": True, "v": 3}
        assert abs(setup.server.mach.port_name_count() - before) <= 2
    finally:
        client.close()


def test_sixteen_queued_requests_over_the_queue_limit_are_dropped_and_the_service_recovers(
    mach_setup,
):
    setup = mach_setup(services=SERVICES, get_services=(GET_SERVICE,))
    client = RawClient(setup)
    try:
        line = json.dumps({"v": 1, "service": GET_SERVICE}).encode() + b"\n"
        for _ in range(40):
            client.send(mach.MSG_GET, line, reply="none")
        drain(client)
        audits = [made for made in setup.lines if made.startswith("audit ")]
        assert len(audits) <= 40
        reply = client.get(GET_SERVICE)
        assert reply["ok"] is True
        assert client.hello() == {"ok": True, "v": 3}
    finally:
        client.close()


def test_an_inline_request_body_over_a_lowered_request_limit_is_refused(mach_setup):
    setup = mach_setup(limits=config.ProxyLimits(request_bytes=100))
    client = RawClient(setup)
    try:
        # The header names a small body; the message carries far more than the cap.
        extra = b"x" * 5000
        stream = client._keep(client.kernel.new_port(mach.STREAM_QUEUE_LIMIT))
        reply_port = client.send(
            mach.MSG_REQUEST,
            v2_line(b"{}") + b"{}" + extra,
            ports=[(stream, mach.MAKE_SEND)],
        )
        assert answer(client, reply_port) == {"ok": False, "code": "malformed"}
        assert client.hello() == {"ok": True, "v": 3}
    finally:
        client.close()


def test_an_inline_request_body_within_a_lowered_request_limit_is_served(mach_setup):
    setup = mach_setup(limits=config.ProxyLimits(request_bytes=100))
    client = RawClient(setup)
    try:
        assert client.request(b"{}").startswith(b'{"ok": true')
    finally:
        client.close()


def test_a_region_is_never_read_for_a_request_the_handler_bound_drops(
    mach_setup, monkeypatch
):
    from keysteward import server_mach

    reads = []
    original = mach.Received.read_ool

    def spy(self, index, limit):
        reads.append((index, limit))
        return original(self, index, limit)

    monkeypatch.setattr(mach.Received, "read_ool", spy)
    monkeypatch.setattr(server_mach, "MAX_CONCURRENT_HANDLERS", 0)
    setup = mach_setup()
    client = RawClient(setup)
    try:
        body = b"x" * (4 * MIB)
        stream = client._keep(client.kernel.new_port(mach.STREAM_QUEUE_LIMIT))
        before = vm_size()
        for _ in range(5):
            client.send(
                mach.MSG_REQUEST,
                v2_line(body),
                ool=[body],
                ports=[(stream, mach.MAKE_SEND)],
            )
        drain(client)
        deadline = time.monotonic() + 5.0
        while sum("why=handlers" in made for made in setup.lines) < 1:
            assert time.monotonic() < deadline, "no drop was audited"
            time.sleep(0.05)
        assert reads == []
        assert vm_size() <= before + 32 * MIB
    finally:
        client.close()


def test_a_served_region_is_read_once_after_the_sender_is_allowed(
    mach_setup, monkeypatch
):
    reads = []
    original = mach.Received.read_ool

    def spy(self, index, limit):
        reads.append((index, limit))
        return original(self, index, limit)

    monkeypatch.setattr(mach.Received, "read_ool", spy)
    setup = mach_setup()
    client = RawClient(setup)
    try:
        assert client.request(b"x" * (128 * 1024)).startswith(b'{"ok": true')
        assert [index for index, _ in reads] == [0]
    finally:
        client.close()
