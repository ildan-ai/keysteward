"""Out-of-line regions are judged before they are read, and a bad page is not fatal."""

from __future__ import annotations

import ctypes
import json
import mmap
import os
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

import pytest

from keysteward import mach
from mach_support import RawClient
from test_unix_proxy import ToolVerifier, v2_line

mac_only = pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")
pytestmark = [mac_only]

# Well under the 16 MiB request limit, so size is never why the request fails.
SIZE = 1024 * 1024
MIB = 1024 * 1024
# Large enough that eight leaked regions would show in the size check below.
BIG = 8 * 1024 * 1024
CHILD = Path(__file__).resolve().parent / "mach_serve_child.py"
GET_SERVICE = "gamma"


def answer(client: RawClient, reply_port: int) -> dict:
    got = client.answer(reply_port) if reply_port else None
    assert got is not None, "no answer came back"
    assert got.msg_id == mach.MSG_ANSWER, "the reply was not an answer"
    try:
        return json.loads((got.body() or b"").decode())
    finally:
        got.destroy()


class Child:
    """A served MachServer in a child process the test talks to over pipes."""

    def __init__(self, folder: Path, mode: str) -> None:
        self.proc = subprocess.Popen(
            [sys.executable, str(CHILD), str(folder), mode],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        self.name = self.proc.stdout.readline().strip()
        if self.name == "skip":
            self.proc.terminate()
            self.proc.wait(timeout=10)
            pytest.skip("this session cannot register a Mach service name")

    def alive(self) -> bool:
        return self.proc.poll() is None

    def report(self) -> Tuple[int, int]:
        """Port names held and the size of the regions that are not malloc's."""
        self.proc.stdin.write("report\n")
        self.proc.stdin.flush()
        words = dict(
            part.split("=") for part in self.proc.stdout.readline().strip().split()
        )
        return int(words["names"]), int(words["vm"])

    def close(self) -> None:
        if self.proc.stdin:
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=10)


@pytest.fixture
def child(short_dir):
    made: List[Child] = []

    def build(mode: str) -> Child:
        made_kid = Child(short_dir, mode)
        made.append(made_kid)
        return made_kid

    yield build
    for made_kid in made:
        made_kid.close()


class Truncated:
    """A shared file mapping shrunk to zero, so touching it raises SIGBUS."""

    def __init__(self, folder: Path, size: int) -> None:
        path = folder / f"truncated-{size}-{id(self)}"
        self.fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
        os.ftruncate(self.fd, size)
        self.map = mmap.mmap(self.fd, size, flags=mmap.MAP_SHARED)
        self.address = ctypes.addressof(ctypes.c_char.from_buffer(self.map))
        # Shrinking the file under the mapping is what makes a touch fatal.
        os.ftruncate(self.fd, 0)
        self.size = size


def send_region(client: RawClient, region: Truncated) -> int:
    stream = client._keep(client.kernel.new_port(mach.STREAM_QUEUE_LIMIT))
    return client.send(
        mach.MSG_REQUEST,
        v2_line(b"x" * region.size),
        ool=[(region.address, region.size)],
        ports=[(stream, mach.MAKE_SEND)],
    )


def test_a_truncated_shared_region_from_a_refused_sender_does_not_kill_the_service(
    child, short_dir
):
    kid = child("refuse")
    client = RawClient(kid.name)
    try:
        region = Truncated(short_dir, SIZE)
        reply = send_region(client, region)
        assert answer(client, reply) == {"ok": False, "code": "peer-refused"}
        assert kid.alive()
        assert client.hello() == {"ok": True, "v": 3}
    finally:
        client.close()


def test_a_truncated_shared_region_from_a_listed_sender_is_refused_malformed_and_the_service_serves_on(
    child, short_dir
):
    kid = child("allow")
    client = RawClient(kid.name)
    try:
        region = Truncated(short_dir, SIZE)
        reply = send_region(client, region)
        assert answer(client, reply) == {"ok": False, "code": "malformed"}
        assert kid.alive()
        assert client.hello() == {"ok": True, "v": 3}
        assert client.get(GET_SERVICE)["ok"] is True
    finally:
        client.close()


def test_a_region_from_a_refused_sender_is_never_read(mach_setup, monkeypatch):
    setup = mach_setup(verifier=ToolVerifier(allow=False))
    seen: List[bytes] = []
    monkeypatch.setattr(
        mach.Received, "read_ool", lambda self, index, limit: seen.append(None)
    )
    client = RawClient(setup)
    try:
        body = b"x" * 4096
        stream = client._keep(client.kernel.new_port(mach.STREAM_QUEUE_LIMIT))
        reply = client.send(
            mach.MSG_REQUEST,
            v2_line(body),
            ool=[body],
            ports=[(stream, mach.MAKE_SEND)],
        )
        assert answer(client, reply) == {"ok": False, "code": "peer-refused"}
        assert seen == []
    finally:
        client.close()


@pytest.mark.parametrize(
    "mode, code", [("allow", "malformed"), ("refuse", "peer-refused")]
)
def test_repeated_unreadable_regions_leave_port_names_and_memory_where_they_were(
    child, short_dir, mode, code
):
    kid = child(mode)
    before_names, before_vm = kid.report()
    for _ in range(8):
        client = RawClient(kid.name)
        try:
            region = Truncated(short_dir, BIG)
            reply = send_region(client, region)
            assert answer(client, reply) == {"ok": False, "code": code}
        finally:
            client.close()
    after_names, after_vm = kid.report()
    assert after_names <= before_names + 1
    assert after_vm - before_vm < 16 * MIB
    assert kid.alive()


def test_a_readable_region_from_an_allowed_sender_reaches_the_upstream(mach_setup):
    """The copy path still carries a body that is over the inline bound, byte for byte."""
    setup = mach_setup()
    body = bytes(range(256)) * 400
    assert mach.MAX_INLINE_BODY < len(body) <= setup.server._proxy.limits.request_bytes
    client = RawClient(setup)
    try:
        assert client.request(body).startswith(b'{"ok": true')
    finally:
        client.close()
    assert [sent[3] for sent in setup.upstream.sent] == [body]
