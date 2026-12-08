"""The Darwin peer race: the audit token and the unique ids pin the pids.

T-M2 (a recycled peer pid) and T-M3 (a recycled ancestor pid) are refused with
why "pid-race", on the stand-in kernel on every host and on the real kernel's
measurement runs. The unit part runs on the stand-ins of ``darwin_fakes``; the
real-kernel part needs macOS and the measurements only run when the operator
sets ``KS_MEASURE=1``.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import platform
import signal
import struct
import subprocess
import sys
import time
import uuid
from types import SimpleNamespace
from typing import Callable, Optional

import pytest

from darwin_fakes import FakeConn, FakeKernel, make_inspector
from keysteward import mach
from keysteward.peer import base as pbase
from keysteward.peer import darwin as pdarwin
from test_broker import write_tool  # noqa: F401

mac_only = pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")
measure = pytest.mark.skipif(
    os.environ.get("KS_MEASURE") != "1", reason="operator measurement"
)

TOOL_NAME = "my-llm-cli"
TOOL_PID = 700
PEER_PID = 701
RECYCLE_SPAWN_LIMIT = 150000

# The child sends one audited message to the service name on its command line,
# then waits on stdin, so the parent holds its token while it stays alive.
CHILD_CODE = (
    "import sys; sys.path.insert(0, %r); from keysteward import mach; "
    "k = mach.Mach(); kr, p = k.look_up(sys.argv[1]); "
    "k.send(mach.Outgoing(dest=p, dest_right=mach.COPY_SEND, "
    "msg_id=mach.MSG_HELLO), 2000); sys.stdin.buffer.read()"
) % os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")

# Like CHILD_CODE, but after its message the child waits for one byte on stdin and
# then becomes another program that never sends.
EXEC_CHILD_CODE = CHILD_CODE.replace("import sys;", "import os, sys;", 1).replace(
    "sys.stdin.buffer.read()",
    "sys.stdin.buffer.read(1); os.execv('/bin/sleep', ['sleep', '60'])",
)


def send_here(kernel, port) -> None:
    """Send one audited message to the port from this process."""
    out = mach.Outgoing(dest=port, dest_right=mach.COPY_SEND, msg_id=mach.MSG_HELLO)
    assert kernel.send(out, 2000) == 0


def send_from_child(kernel, port, code: str = CHILD_CODE) -> subprocess.Popen:
    """Start a child that sends one audited message to the port's service name.

    A bare port name means nothing to another process, so the receive right is
    published under a fresh service name the child can look up. The name is
    registered to this exact port, so the child's message reaches the caller's
    receive. `code` is the program the child runs.
    """
    name = mach.service_name(f"/nonexistent/{uuid.uuid4().hex}")
    if kernel.register(name, port) != 0:
        pytest.skip("this session cannot register a Mach service name")
    return subprocess.Popen(
        [sys.executable, "-I", "-c", code, name], stdin=subprocess.PIPE
    )


def send_from_exec_child(kernel, port) -> subprocess.Popen:
    """A child that sends one audited message, then waits to exec another program."""
    return send_from_child(kernel, port, EXEC_CHILD_CODE)


def token_of_next_message(send):
    """The sender of one message sent to a fresh port, and a cleanup.

    The sender is an object with a ``token`` attribute: the 32 audit token
    bytes the kernel stamped on the received message's trailer.
    """
    kernel = mach.Mach()
    port = kernel.new_port(mach.SERVICE_QUEUE_LIMIT, send_right=True)
    try:
        sent = send(kernel, port)
        message = kernel.receive(port, 5000)
    except BaseException:
        kernel.destroy_port(port)
        raise
    if not isinstance(message, mach.Received) or message.token is None:
        kernel.destroy_port(port)
        pytest.fail("no audited message arrived on the fresh port")
    sender = SimpleNamespace(token=struct.pack("=8I", *message.token))
    if sent is not None:
        sender.child = sent
    return sender, lambda: kernel.destroy_port(port)


def build_chain(monkeypatch, short_dir, peer_puniqueid: Optional[int] = None):
    """Kernel, served chain (native peer under the sanctioned tool) and verifier."""
    kernel = FakeKernel()
    tool = write_tool(short_dir, TOOL_NAME)
    tool_proc = kernel.add(TOOL_PID, str(tool), argv=(str(tool),))
    fields = {"ppid": TOOL_PID}
    fields["puniqueid"] = (
        tool_proc.uniqueid if peer_puniqueid is None else peer_puniqueid
    )
    kernel.add(PEER_PID, "/opt/ksteward-helper", **fields)
    inspector = make_inspector(kernel, monkeypatch)
    verifier = pbase.PeerVerifier(inspector, {"tool": str(tool)}, os.getuid())
    return kernel, verifier


def recycle_pid(target: int) -> bool:
    """Spawn short-lived processes until one takes `target`; False on giving up."""
    for _ in range(RECYCLE_SPAWN_LIMIT):
        proc = subprocess.Popen(["/usr/bin/true"])
        pid = proc.pid
        proc.wait(timeout=30)
        if pid == target:
            return True
    return False


def recycle_pid_live(target: int) -> Optional[subprocess.Popen]:
    """Spawn blocking processes until one takes `target`; the live proc or None."""
    for _ in range(RECYCLE_SPAWN_LIMIT):
        proc = subprocess.Popen(["/bin/cat"], stdin=subprocess.PIPE)
        if proc.pid == target:
            return proc
        proc.stdin.close()
        proc.wait(timeout=30)
    return None


@mac_only
def test_real_token_is_read_and_matches_this_process():
    sender, cleanup = token_of_next_message(send_here)
    try:
        inspector = pdarwin.DarwinInspector()
        assert inspector.peer(sender) == (os.getuid(), os.getpid())
        assert struct.unpack("=8I", sender.token)[5] == os.getpid()
        info = inspector.info(os.getpid())
        assert info is not None
        # The kernel reports the real Python executable inside its app bundle,
        # not the sys.executable link, so compare with an independent read.
        buffer = ctypes.create_string_buffer(4096)
        libproc = ctypes.CDLL(ctypes.util.find_library("proc"), use_errno=True)
        assert libproc.proc_pidpath(os.getpid(), buffer, 4096) > 0
        assert info.exec_path == buffer.value.decode()
    finally:
        cleanup()


@mac_only
def test_real_unique_id_struct_is_56_bytes_and_parent_link_holds():
    libproc = ctypes.CDLL(ctypes.util.find_library("proc"), use_errno=True)
    libproc.proc_pidinfo.restype = ctypes.c_long
    libproc.proc_pidinfo.argtypes = [
        ctypes.c_int,
        ctypes.c_uint,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_int,
    ]

    def unique_ids(pid: int):
        buf = (ctypes.c_ubyte * 56)()
        assert libproc.proc_pidinfo(pid, 17, 0, buf, 56) == 56
        return struct.unpack_from("=QQ", bytes(buf), 16)

    own_uniqueid, own_puniqueid = unique_ids(os.getpid())
    parent_uniqueid, _ = unique_ids(os.getppid())
    assert own_puniqueid == parent_uniqueid
    assert own_uniqueid != own_puniqueid


@mac_only
@measure
def test_real_recycled_pid_is_refused_measurement():
    """UNVERIFIED until the operator runs it with KS_MEASURE=1.

    A live child sends one audited message and stays until `peer` has read its
    audit token; it then exits, a new process takes its pid, and `info` on the
    held identity refuses it.
    """
    child: Optional[subprocess.Popen] = None
    holder: Optional[subprocess.Popen] = None
    cleanup: Optional[Callable[[], None]] = None
    try:
        sender, cleanup = token_of_next_message(send_from_child)
        child = sender.child
        inspector = pdarwin.DarwinInspector()
        pid = struct.unpack("=8I", sender.token)[5]
        assert inspector.peer(sender) == (os.getuid(), child.pid)
        assert child.poll() is None
        child.stdin.close()
        child.wait(timeout=30)
        holder = recycle_pid_live(child.pid)
        if holder is None:
            pytest.skip("could not force a pid recycle in 150000 spawns")
        assert holder.poll() is None
        with pytest.raises(pbase.PidRace):
            inspector.info(pid)
        print(platform.mac_ver(), sys.version)
    finally:
        if holder is not None:
            holder.stdin.close()
            holder.wait(timeout=30)
        if child is not None:
            if child.stdin is not None and not child.stdin.closed:
                child.stdin.close()
            if child.poll() is None:
                try:
                    child.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=30)
        if cleanup is not None:
            cleanup()


@mac_only
@measure
def test_real_recycled_ancestor_is_refused_measurement():
    """UNVERIFIED until the operator runs it with KS_MEASURE=1.

    A stand-in ancestor spawns a grandchild and prints both pids; after the
    first read records the parent link, the ancestor exits, its pid is
    recycled, and the parent link no longer holds: `info` refuses it.
    """
    ancestor = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import subprocess, sys, time\n"
            "grand = subprocess.Popen([sys.executable, '-c', "
            "'import time; time.sleep(120)'])\n"
            "print(grand.pid, flush=True)\n"
            "time.sleep(120)\n",
        ],
        stdout=subprocess.PIPE,
    )
    grand_pid: Optional[int] = None
    try:
        line = ancestor.stdout.readline()  # type: ignore[union-attr]
        grand_pid = int(line.split()[0])
        inspector = pdarwin.DarwinInspector()
        assert inspector.info(grand_pid) is not None
        # The ancestor leaves (we end it), and another process takes its pid.
        ancestor.terminate()
        ancestor.wait(timeout=30)
        if not recycle_pid(ancestor.pid):
            pytest.skip("could not force a pid recycle in 150000 spawns")
        with pytest.raises(pbase.PidRace):
            inspector.info(ancestor.pid)
        print(platform.mac_ver(), sys.version)
    finally:
        if ancestor.poll() is None:
            ancestor.terminate()
        if grand_pid is not None:
            try:
                os.kill(grand_pid, signal.SIGKILL)
            except OSError:
                pass
        ancestor.stdout.close()  # type: ignore[union-attr]
        ancestor.wait(timeout=30)


def test_recycled_peer_pid_is_refused_with_pid_race(monkeypatch, short_dir):
    """T-M2, unit part: another process takes the peer pid mid-read."""
    kernel, verifier = build_chain(monkeypatch, short_dir)

    def replace_peer() -> None:
        tool_uniqueid = kernel.procs[TOOL_PID].uniqueid
        kernel.replace(
            PEER_PID, "/opt/other-program", ppid=TOOL_PID, puniqueid=tool_uniqueid
        )

    kernel.hooks[("pidinfo", PEER_PID, 1)] = replace_peer
    verdict = verifier.verify(FakeConn(PEER_PID))
    assert verdict.pid == PEER_PID
    assert verdict.why == "pid-race"
    assert not verdict.allowed

    kernel, verifier = build_chain(monkeypatch, short_dir)
    served = verifier.verify(FakeConn(PEER_PID))
    assert served.tool == "tool"


def test_recycled_ancestor_is_refused_with_pid_race(monkeypatch, short_dir):
    """T-M3, unit part: another process takes the tool's pid mid-read."""
    kernel, verifier = build_chain(monkeypatch, short_dir)
    kernel.hooks[("pidpath", TOOL_PID, 1)] = lambda: kernel.replace(
        TOOL_PID, str(write_tool(short_dir, TOOL_NAME))
    )
    verdict = verifier.verify(FakeConn(PEER_PID))
    assert verdict.pid == PEER_PID
    assert verdict.why == "pid-race"
    assert not verdict.allowed

    kernel, verifier = build_chain(monkeypatch, short_dir)
    served = verifier.verify(FakeConn(PEER_PID))
    assert served.tool == "tool"


def test_parent_link_with_the_wrong_unique_id_is_refused(monkeypatch, short_dir):
    """The peer's p_puniqueid names a process that is no longer its parent."""
    kernel, verifier = build_chain(monkeypatch, short_dir, peer_puniqueid=999999)
    verdict = verifier.verify(FakeConn(PEER_PID))
    assert verdict.pid == PEER_PID
    assert verdict.why == "pid-race"
    assert not verdict.allowed

    kernel, verifier = build_chain(monkeypatch, short_dir)
    served = verifier.verify(FakeConn(PEER_PID))
    assert served.tool == "tool"


@mac_only
@measure
def test_real_exec_bumps_the_pid_version_and_the_token_path_read_fails():
    """UNVERIFIED until the operator runs it with KS_MEASURE=1.

    A child sends one audited message, then execs another program. The path
    read through the message's token names the program that sent it while the
    child is unchanged and fails after the exec; a read by bare pid names the
    new program, which is why the judgement reads by token.
    """
    sender, cleanup = token_of_next_message(send_from_exec_child)
    child = sender.child
    try:
        inspector = pdarwin.DarwinInspector()
        words = struct.unpack("=8I", sender.token)
        before = inspector.path_of_token(words)
        assert before is not None
        assert before == pdarwin.executable_path(child.pid)
        child.stdin.write(b"x")
        child.stdin.flush()
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if (pdarwin.executable_path(child.pid) or "").endswith("/sleep"):
                break
            time.sleep(0.05)
        assert (pdarwin.executable_path(child.pid) or "").endswith("/sleep")
        assert inspector.path_of_token(words) is None
        print(platform.mac_ver(), sys.version)
    finally:
        child.kill()
        child.wait(timeout=30)
        child.stdin.close()
        cleanup()
