"""The macOS request path wired into the daemon and the start command.

The daemon builds its server from the platform, `start` names the Mach
service and records the kernel's executable path in the pid file, and an
`OSError` anywhere in the start sequence is refused like any other refusal.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import subprocess
import sys
from pathlib import Path
from typing import Dict

import pytest

from keysteward import cli, daemon
from keysteward.server import Server
from keysteward.server_mach import MachServer
from test_broker import SENTINEL, start_env  # noqa: F401

mac_only = pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")


def test_server_class_matches_the_platform():
    assert daemon.server_class("darwin") is MachServer
    assert daemon.server_class("linux") is Server
    assert daemon.server_class("win32") is Server


def test_effective_path_lines_with_and_without_a_service():
    socket = "/state/keysteward/run/keysteward.sock"
    log = "/state/keysteward/keysteward.log"
    status = "/state/keysteward/status"
    sources = {"socket": "default", "log": "KEYSTEWARD_LOG", "status": "default"}
    old = [
        "paths this start will use:",
        f"  socket: {socket} (default)",
        f"  log: {log} (set by KEYSTEWARD_LOG)",
        f"  status: {status} (default)",
    ]
    assert cli.effective_path_lines(socket, log, status, sources) == old
    assert cli.effective_path_lines(
        socket, log, status, sources, service="com.example.x"
    ) == [
        old[0],
        old[1],
        "  service: com.example.x (instance: the socket path)",
        old[2],
        old[3],
    ]


def _sleep_child() -> "subprocess.Popen[bytes]":
    return subprocess.Popen(["/bin/sleep", "5"])


def test_write_pidfile_with_and_without_an_executable_path(tmp_path):
    path = str(tmp_path / "pid")
    child = _sleep_child()
    try:
        cli.write_pidfile(path, child.pid)
        with open(path) as fh:
            assert len(fh.read().splitlines()) == 3
        record = cli.read_pidfile(path)
        assert record is not None and "exe" not in record
        assert record["pid"] == str(child.pid)
        cli.write_pidfile(path, child.pid, exe="/usr/bin/true")
        with open(path) as fh:
            lines = fh.read().splitlines()
        assert len(lines) == 4
        assert lines[3] == "/usr/bin/true"
        record = cli.read_pidfile(path)
        assert record is not None and record["exe"] == "/usr/bin/true"
        assert (os.stat(path).st_mode & 0o777) == 0o600
    finally:
        child.terminate()
        child.wait()


@mac_only
def test_executable_path_matches_proc_pidpath():
    libproc = ctypes.CDLL(ctypes.util.find_library("proc"), use_errno=True)
    path = ctypes.create_string_buffer(4096)
    assert libproc.proc_pidpath(os.getpid(), path, 4096) > 0
    expected = path.value.decode()
    from keysteward.peer import darwin

    assert darwin.executable_path(os.getpid()) == expected
    assert darwin.executable_path(2**30) is None


def _child_code(src: str) -> str:
    return f"""
import sys
sys.path.insert(0, {src!r})
import keysteward.daemon
import keysteward.peer


def broken_inspector(*args, **kwargs):
    raise OSError(24, "Too many open files")


keysteward.peer.DarwinInspector = broken_inspector
sys.exit(keysteward.daemon.main([]))
"""


@mac_only
def test_start_refuses_when_the_inspector_cannot_be_built(short_dir):
    """A start whose peer check cannot be built refuses before any key is read."""
    src = str(Path(__file__).resolve().parents[1] / "src")
    env: Dict[str, str] = start_env(short_dir, KEYSTEWARD_STAND_IN_VALUE=SENTINEL)
    result = subprocess.run(
        [sys.executable, "-I", "-c", _child_code(src)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=30,
        env=env,
    )
    out, err = result.stdout, result.stderr
    assert result.returncode == 2
    assert b"Traceback" not in err
    assert SENTINEL.encode() not in out
    assert SENTINEL.encode() not in err
    lines = [line for line in err.decode().splitlines() if line.strip()]
    assert len(lines) == 1
    assert lines[0].startswith("keysteward:")
    assert "could not start" in lines[0]
    assert "refusing to serve" in lines[0]
    assert "Too many open files" in lines[0]
    assert not os.path.exists(env["KEYSTEWARD_STATUS"])
    assert b"serving" not in err


def _dead_port_child_code(src: str) -> str:
    return f"""
import sys
sys.path.insert(0, {src!r})
import keysteward.daemon
import keysteward.mach

DEAD_PORT = 0x10004009


def dead(self, port, timeout_ms):
    return DEAD_PORT


keysteward.mach.Mach.receive = dead
sys.exit(keysteward.daemon.main([]))
"""


@mac_only
def test_the_daemon_exits_nonzero_with_one_line_when_the_service_port_dies(short_dir):
    """A receive loop that gave up must not leave a live daemon that answers nothing."""
    src = str(Path(__file__).resolve().parents[1] / "src")
    env: Dict[str, str] = start_env(short_dir, KEYSTEWARD_STAND_IN_VALUE=SENTINEL)
    result = subprocess.run(
        [sys.executable, "-I", "-c", _dead_port_child_code(src)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=60,
        env=env,
    )
    err = result.stderr.decode()
    assert result.returncode == 3
    assert SENTINEL not in err
    failed = [line for line in err.splitlines() if "the service port failed" in line]
    assert len(failed) == 1
    assert "0x10004009" in failed[0]
    assert "Traceback" not in err
    assert not os.path.exists(env["KEYSTEWARD_STATUS"])


def _name_and_codes_child_code(src: str) -> str:
    return f"""
import sys
sys.path.insert(0, {src!r})
import keysteward.daemon
import keysteward.server_mach


def refuse(self):
    # An OSError built from a message alone carries no strerror.
    raise OSError("cannot register the service com.example.x: 0x44c, 0x44e")


keysteward.server_mach.MachServer.bind = refuse
sys.exit(keysteward.daemon.main([]))
"""


@mac_only
def test_a_start_failure_without_an_errno_still_logs_its_service_name_and_codes(
    short_dir,
):
    src = str(Path(__file__).resolve().parents[1] / "src")
    env: Dict[str, str] = start_env(short_dir, KEYSTEWARD_STAND_IN_VALUE=SENTINEL)
    result = subprocess.run(
        [sys.executable, "-I", "-c", _name_and_codes_child_code(src)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=60,
        env=env,
    )
    err = result.stderr.decode()
    assert result.returncode == 2
    assert SENTINEL not in err
    lines = [line for line in err.splitlines() if "could not start" in line]
    assert len(lines) == 1
    assert "com.example.x" in lines[0]
    assert "0x44c" in lines[0] and "0x44e" in lines[0]
    assert "Traceback" not in err


@mac_only
def test_start_stops_the_broker_when_its_program_path_cannot_be_recorded(
    tmp_path, monkeypatch, capsys
):
    from keysteward.peer import darwin

    monkeypatch.setattr(darwin, "executable_path", lambda pid: None)
    paths = {
        "pid": str(tmp_path / "pid"),
        "log": str(tmp_path / "log"),
        "status": str(tmp_path / "status"),
    }
    read_fd, write_fd = os.pipe()
    os.write(write_fd, b".")
    child = _sleep_child()
    try:
        assert cli._await_broker(paths, child, read_fd) == 1
        child.wait(timeout=20)
        lines = [line for line in capsys.readouterr().err.splitlines() if line.strip()]
        assert len(lines) == 1
        assert "could not record" in lines[0]
        assert not os.path.exists(paths["pid"])
    finally:
        os.close(read_fd)
        os.close(write_fd)
        if child.poll() is None:
            child.kill()
            child.wait()


@mac_only
def test_a_later_failure_to_record_removes_the_earlier_record(tmp_path, monkeypatch):
    from keysteward.peer import darwin

    monkeypatch.setattr(darwin, "executable_path", lambda pid: None)
    paths = {
        "pid": str(tmp_path / "pid"),
        "log": str(tmp_path / "log"),
        "status": str(tmp_path / "status"),
    }
    with open(paths["pid"], "w") as handle:
        handle.write("stale")
    child = _sleep_child()
    try:
        assert cli._record_or_stop(paths["pid"], child) is False
        assert not os.path.exists(paths["pid"])
        child.wait(timeout=20)
        assert child.poll() is not None
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
