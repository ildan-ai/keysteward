"""The message names the process that sent it: real senders on the real kernel."""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Iterator, List, Tuple

import pytest

from keysteward.errors import BrokerError
from keysteward.peer import base as pbase
from keysteward.peer import darwin as pdarwin
from mach_support import PRELUDE, MachRig
from test_broker import FIVE, mac_only
from test_mach_identity import env_for

pytestmark = [mac_only]

SENDER_CODE = (
    PRELUDE
    + """
import json, os, sys, time
name, go, out = sys.argv[1:4]
while not os.path.exists(go): time.sleep(0.05)
kr, send = kernel.look_up(name)
reply = kernel.new_port(5)
line = json.dumps({"v": 1, "service": "ALPHA_API_KEY"}).encode() + b"\\n"
msg = mach.Outgoing(dest=send, dest_right=mach.COPY_SEND, msg_id=mach.MSG_GET,
    body=line, reply=reply, reply_right=mach.MAKE_SEND_ONCE)
assert kernel.send(msg, 2000) == 0
got = kernel.receive(reply, 5000)
open(out, "w").write("answered" if isinstance(got, mach.Received) else "silent")
"""
)

PARENT_CODE = """\
import subprocess, sys, os
child = subprocess.Popen([sys.executable, "-I", "-c", sys.argv[4], *sys.argv[1:4]])
print(child.pid, flush=True)
os.execv("/bin/sleep", ["sleep", "60"])
"""


def proc_path(pid: int) -> str:
    """The kernel's path for a pid, read through libproc, or an empty string."""
    libproc = ctypes.CDLL(ctypes.util.find_library("proc"), use_errno=True)
    buffer = ctypes.create_string_buffer(4096)
    found = libproc.proc_pidpath(pid, buffer, 4096)
    return buffer.value.decode() if found > 0 else ""


def wait_until(check, seconds: float = 15.0) -> bool:
    """Polls `check` every 0.05 s until it holds or the time is up."""
    limit = time.monotonic() + seconds
    result = check()
    while not result and time.monotonic() < limit:
        time.sleep(0.05)
        result = check()
    return result


class RecordingVerifier:
    """Records the token pid and path of every request it is given."""

    def __init__(self, inspector: Any) -> None:
        self.inspector = inspector
        self.pids: List[int] = []
        self.paths: List[str] = []

    def verify(self, conn: Any) -> pbase.PeerVerdict:
        words = struct.unpack("=8I", conn.token)
        self.pids.append(words[5])
        self.paths.append(self.inspector.path_of_token(words) or "")
        return pbase.PeerVerdict("tool", words[5])


@pytest.fixture
def served(short_dir: Path) -> Iterator[Tuple[Any, RecordingVerifier]]:
    """A served service whose verifier records what the kernel named."""
    verifier = RecordingVerifier(pdarwin.DarwinInspector())
    try:
        rig = MachRig(
            short_dir,
            verifier=verifier,
            services=FIVE,
            scopes={"tool": tuple(FIVE)},
            get_services=FIVE,
        )
    except BrokerError as exc:
        if "cannot register" in str(exc):
            pytest.skip("this session cannot register a Mach service name")
        raise
    try:
        yield rig, verifier
    finally:
        rig.stop()


def test_a_grandchild_that_sends_after_its_parent_changed_program_is_named_itself(
    served, tmp_path
):
    """The message is judged as the process that sent it, whatever its relatives did."""
    rig, verifier = served
    go, out = tmp_path / "go", tmp_path / "out"
    parent = subprocess.Popen(
        [
            sys.executable,
            "-I",
            "-c",
            PARENT_CODE,
            rig.server.name,
            str(go),
            str(out),
            SENDER_CODE,
        ],
        stdout=subprocess.PIPE,
        text=True,
        env=env_for(rig),
    )
    grandchild_pid = 0
    try:
        grandchild_pid = int(parent.stdout.readline())
        # The parent has become a program that never sends.
        assert wait_until(lambda: proc_path(parent.pid).endswith("/sleep"))
        go.write_text("go")
        assert wait_until(out.exists)
        assert wait_until(lambda: out.exists() and out.read_text() != "")
        assert out.read_text() == "answered"
        assert verifier.pids == [grandchild_pid]
        assert grandchild_pid != parent.pid
        assert verifier.pids[0] != os.getpid()
    finally:
        parent.kill()
        parent.wait(timeout=10)
        parent.stdout.close()
        if grandchild_pid:
            try:
                os.kill(grandchild_pid, 9)
            except OSError:
                pass


def test_the_token_pid_and_path_agree_with_a_child_the_test_started(served, tmp_path):
    """The path read through the token is the program the child started."""
    rig, verifier = served
    go, out = tmp_path / "go", tmp_path / "out"
    child = subprocess.Popen(
        [sys.executable, "-I", "-c", SENDER_CODE, rig.server.name, str(go), str(out)],
        env=env_for(rig),
    )
    try:
        go.write_text("go")
        assert wait_until(lambda: out.exists() and out.read_text() != "")
        child.wait(timeout=15)
        assert verifier.pids == [child.pid]
        # The child ran this test's interpreter binary, and has already exited.
        assert verifier.paths == [proc_path(os.getpid())]
        assert verifier.paths[0] != ""
    finally:
        child.kill()
        child.wait(timeout=10)
