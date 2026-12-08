"""A sender that changes what it is before the judgement is refused."""

from __future__ import annotations

import os
import select
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Iterator, Tuple

import pytest

from keysteward.errors import BrokerError
from keysteward.peer import base as pbase
from keysteward.peer import darwin as pdarwin
from mach_support import REPO, MachRig
from test_broker import FIVE, SENTINEL, mac_only
from test_mach_identity import audit_lines, env_for
from test_mach_real_sender import wait_until

pytestmark = [mac_only]

SRC = str(REPO / "src")

# The sender sends one real message to the real service, prints "sent", then
# either execs the other listed program or exits, before the service judges
# the message. It prints only ok or a refusal code, never a value.
SENDER_BODY = f"""#!{sys.executable} -I
import json, os, sys
sys.path.insert(0, {SRC!r})
from keysteward import mach
name, mode, waiter = sys.argv[1:4]
kernel = mach.Mach()
kr, send = kernel.look_up(name)
reply = kernel.new_port(5)
line = json.dumps({{"v": 1, "service": "ALPHA_API_KEY"}}).encode() + b"\\n"
msg = mach.Outgoing(dest=send, dest_right=mach.COPY_SEND, msg_id=mach.MSG_GET,
    body=line, reply=reply, reply_right=mach.MAKE_SEND_ONCE)
assert kernel.send(msg, 2000) == 0
print("sent", flush=True)
if mode == "exec":
    os.execv(waiter, [waiter])
if mode == "exit":
    os._exit(0)
got = kernel.receive(reply, 5000)
body = got.body() if isinstance(got, mach.Received) else b""
answer = json.loads(body.decode()) if body else {{}}
print("ok" if answer.get("ok") else answer.get("code", "silent"), flush=True)
"""

WAITER_BODY = f"""#!{sys.executable} -I
import sys
print("waiting", flush=True)
sys.stdin.read()
"""


class GatedVerifier:
    """Holds every judgement until the test has made the sender change."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.gate = threading.Event()

    def verify(self, conn: Any) -> Any:
        self.gate.wait(30)
        return self.inner.verify(conn)


def read_line(proc: subprocess.Popen, seconds: float = 15.0) -> str:
    """One line from the child's binary stdout, or "" when nothing arrives."""
    ready, _, _ = select.select([proc.stdout], [], [], seconds)
    if ready:
        return proc.stdout.readline().decode().strip()
    return ""


@pytest.fixture
def world(
    short_dir: Path,
) -> Iterator[Tuple[Any, GatedVerifier, Path, Path]]:
    """A served service and two listed programs, with a gated judgement."""
    folder = short_dir / "bin"
    folder.mkdir()
    sender = folder / "sender"
    sender.write_text(SENDER_BODY)
    sender.chmod(0o755)
    waiter = folder / "waiter"
    waiter.write_text(WAITER_BODY)
    waiter.chmod(0o755)
    inner = pbase.PeerVerifier(
        pdarwin.DarwinInspector(),
        {"sender": str(sender), "waiter": str(waiter)},
        os.getuid(),
        interpreters=(sys.executable,),
        interpreter_roots=("/",),
    )
    verifier = GatedVerifier(inner)
    try:
        rig = MachRig(
            short_dir,
            verifier=verifier,
            services=FIVE,
            scopes={"sender": tuple(FIVE), "waiter": tuple(FIVE)},
            get_services=FIVE,
        )
    except BrokerError as exc:
        if "cannot register" in str(exc):
            pytest.skip("this session cannot register a Mach service name")
        raise
    try:
        yield rig, verifier, sender, waiter
    finally:
        verifier.gate.set()
        rig.stop()


def start(rig: Any, sender: Path, waiter: Path, mode: str) -> subprocess.Popen:
    return subprocess.Popen(
        [str(sender), rig.server.name, mode, str(waiter)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        bufsize=0,
        env=env_for(rig),
    )


def finish(proc: subprocess.Popen) -> None:
    if proc.stdin is not None:
        proc.stdin.close()
    if proc.stdout is not None:
        proc.stdout.close()
    proc.kill()
    proc.wait(timeout=10)


@pytest.mark.parametrize("mode", ["exec", "exit"])
def test_a_sender_that_changes_program_or_exits_after_sending_is_refused_as_a_race(
    world: Any, mode: str
) -> None:
    rig, verifier, sender, waiter = world
    proc = start(rig, sender, waiter, mode)
    try:
        assert read_line(proc) == "sent"
        if mode == "exec":
            assert read_line(proc) == "waiting"
        else:
            assert proc.wait(timeout=15) == 0
        verifier.gate.set()
        assert wait_until(lambda: len(audit_lines(rig)) == 1)
        line = audit_lines(rig)[0]
        assert "result=peer-refused" in line
        assert "why=pid-race" in line
        assert "tool=none" in line
        everything = "\n".join(rig.lines)
        assert SENTINEL not in everything
        assert SENTINEL not in repr(rig.table)
    finally:
        finish(proc)


def test_a_sender_that_stays_is_judged_and_answered(world: Any) -> None:
    rig, verifier, sender, waiter = world
    proc = start(rig, sender, waiter, "stay")
    try:
        assert read_line(proc) == "sent"
        verifier.gate.set()
        assert read_line(proc) == "ok"
        assert wait_until(lambda: len(audit_lines(rig)) == 1)
        line = audit_lines(rig)[0]
        assert "tool=sender" in line
        assert "result=ok" in line
        assert SENTINEL not in "\n".join(rig.lines)
    finally:
        finish(proc)
