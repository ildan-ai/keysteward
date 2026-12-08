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
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
from typing import Optional

import pytest

from darwin_fakes import FakeConn, FakeKernel, make_inspector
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
    left, right = socket.socketpair()
    try:
        inspector = pdarwin.DarwinInspector()
        assert inspector.peer(left) == (os.getuid(), os.getpid())
        raw = left.getsockopt(0, 6, 32)
        assert struct.unpack("=8I", raw)[5] == os.getpid()
        info = inspector.info(os.getpid())
        assert info is not None
        # The kernel reports the real Python executable inside its app bundle,
        # not the sys.executable link, so compare with an independent read.
        buffer = ctypes.create_string_buffer(4096)
        libproc = ctypes.CDLL(ctypes.util.find_library("proc"), use_errno=True)
        assert libproc.proc_pidpath(os.getpid(), buffer, 4096) > 0
        assert info.exec_path == buffer.value.decode()
    finally:
        left.close()
        right.close()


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

    A live peer connects and stays until `peer` has read its audit token; it
    then exits, a new process takes its pid, and `info` on the held identity
    refuses it.
    """
    folder = tempfile.mkdtemp(dir="/tmp")
    sock_path = os.path.join(folder, "broker.sock")
    server = socket.socket(socket.AF_UNIX)
    conn: Optional[socket.socket] = None
    child: Optional[subprocess.Popen] = None
    holder: Optional[subprocess.Popen] = None
    try:
        server.bind(sock_path)
        server.listen(1)
        server.settimeout(30)
        child = subprocess.Popen(
            [
                sys.executable,
                "-c",
                f"import socket, sys; s = socket.socket(socket.AF_UNIX); "
                f"s.connect({sock_path!r}); sys.stdin.buffer.read()",
            ],
            stdin=subprocess.PIPE,
        )
        conn, _ = server.accept()
        inspector = pdarwin.DarwinInspector()
        assert inspector.peer(conn) == (os.getuid(), child.pid)
        assert child.poll() is None
        child.stdin.close()
        child.wait(timeout=30)
        holder = recycle_pid_live(child.pid)
        if holder is None:
            pytest.skip("could not force a pid recycle in 150000 spawns")
        assert holder.poll() is None
        with pytest.raises(pbase.PidRace):
            inspector.info(child.pid)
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
        if conn is not None:
            conn.close()
        server.close()
        shutil.rmtree(folder, ignore_errors=True)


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
