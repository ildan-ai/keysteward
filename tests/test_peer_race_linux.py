"""The Linux peer race: SO_PEERPIDFD is required, and the liveness check comes last.

The /proc reads of the peer happen first; the pidfd the kernel handed over with
SO_PEERPIDFD is checked for liveness once, after them, so a peer reaped between
the reads and the check is refused as a pid race instead of served. Everything
runs on fake kernel answers and a fake /proc, on any Unix, with no real sockets.
"""

import inspect
import os
import shutil
import sys
from pathlib import Path
from typing import Any, List, Tuple

import pytest

from keysteward import peer as kpeer
from keysteward.peer import base as pbase
from keysteward.peer import linux as plinux
from keysteward.peer import none as pnone
from launcher_support import Machine
from test_broker import FAKE_PIN, FakePeerConn  # noqa: F401

unix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="the Linux layer runs on Unix"
)


@unix_only
def test_a_kernel_without_peerpidfd_refuses_to_serve_with_why_kernel(
    monkeypatch, short_dir
):
    release: Any = type("Uname", (), {"release": "5.15.0-1-test"})()
    monkeypatch.setattr(os, "uname", lambda: release)
    monkeypatch.setattr(kpeer.launch, "load_pin", lambda uid, folder=None: FAKE_PIN)
    measured = frozenset({"darwin", "linux"})
    inspector = kpeer.make_inspector("linux", measured, peerpidfd=False)
    assert isinstance(inspector, pnone.NoInspector)
    assert "5.15.0-1-test" in inspector.reason
    assert "6.5" in inspector.reason
    assert inspector.refusal_why == "kernel"
    verdict = pbase.PeerVerifier(inspector, {}, os.getuid()).verify(FakePeerConn(10))
    assert not verdict.allowed and verdict.why == "kernel"
    # The control: a kernel that answers SO_PEERPIDFD gets the Linux layer.
    assert isinstance(
        kpeer.make_inspector("linux", measured, peerpidfd=True),
        plinux.LinuxInspector,
    )


@unix_only
def test_the_proc_reads_come_before_the_liveness_check(short_dir, monkeypatch):
    machine = Machine(short_dir)
    machine.honest_chain()
    calls: List[Tuple[str, ...]] = []
    real_read_bytes = plinux._read_bytes
    real_readlink = os.readlink

    def read_bytes(folder: str, name: str) -> bytes:
        calls.append(("read", folder, name))
        return real_read_bytes(folder, name)

    def readlink(path: str) -> str:
        calls.append(("readlink", path))
        return real_readlink(path)

    def alive(fd: int) -> bool:
        calls.append(("alive",))
        return True

    monkeypatch.setattr(plinux, "_read_bytes", read_bytes)
    monkeypatch.setattr(plinux.os, "readlink", readlink)
    read_end, write_end = os.pipe()
    try:
        inspector = plinux.LinuxInspector(
            proc_root=str(machine.proc), pidfd_alive=alive, pin=machine.pin()
        )
        assert inspector.peer(FakePeerConn(10, pidfd=read_end)) == (os.getuid(), 10)
        assert inspector.info(10) is not None
    finally:
        os.close(write_end)
    live = [i for i, event in enumerate(calls) if event[0] == "alive"]
    assert len(live) == 1
    at = live[0]
    assert at == len(calls) - 1 and at > 0
    for event in calls[:at]:
        assert event[0] in ("read", "readlink")
        assert f"{os.sep}10{os.sep}" in event[1] or event[1].endswith(f"{os.sep}10")


@unix_only
def test_a_peer_reaped_between_the_reads_and_the_liveness_check_is_refused_with_pid_race(
    short_dir,
):
    machine = Machine(short_dir)
    machine.honest_chain()
    read_end, write_end = os.pipe()
    try:
        inspector = plinux.LinuxInspector(
            proc_root=str(machine.proc),
            pidfd_alive=lambda fd: False,
            pin=machine.pin(),
        )
        verdict = machine.verifier(inspector).verify(FakePeerConn(10, pidfd=read_end))
        assert not verdict.allowed
        assert verdict.why == "pid-race"
        assert verdict.pid == 10
    finally:
        os.close(write_end)
    # The control: a pidfd that still reports the peer serves the walk.
    read_end, write_end = os.pipe()
    try:
        served = plinux.LinuxInspector(
            proc_root=str(machine.proc),
            pidfd_alive=lambda fd: True,
            pin=machine.pin(),
        )
        verdict = machine.verifier(served).verify(FakePeerConn(10, pidfd=read_end))
        assert verdict.allowed and verdict.tool == "tool" and verdict.pid == 10
    finally:
        os.close(write_end)


@unix_only
def test_a_peer_whose_proc_reads_fail_is_a_race_when_its_pidfd_is_dead_and_unreadable_when_alive(
    short_dir,
):
    machine = Machine(short_dir)
    machine.honest_chain()
    shutil.rmtree(machine.proc / "10")
    read_end, write_end = os.pipe()
    try:
        inspector = plinux.LinuxInspector(
            proc_root=str(machine.proc),
            pidfd_alive=lambda fd: False,
            pin=machine.pin(),
        )
        verdict = machine.verifier(inspector).verify(FakePeerConn(10, pidfd=read_end))
        assert not verdict.allowed
        assert verdict.why == "pid-race"
        assert verdict.pid == 10
    finally:
        os.close(write_end)
    # The control: a pidfd that still reports the peer keeps the plain
    # unreadable result instead of the race verdict.
    read_end, write_end = os.pipe()
    try:
        inspector = plinux.LinuxInspector(
            proc_root=str(machine.proc),
            pidfd_alive=lambda fd: True,
            pin=machine.pin(),
        )
        verdict = machine.verifier(inspector).verify(FakePeerConn(10, pidfd=read_end))
        assert not verdict.allowed
        assert verdict.why == "unreadable"
    finally:
        os.close(write_end)


@unix_only
def test_a_connection_with_no_pidfd_is_refused(short_dir):
    machine = Machine(short_dir)
    machine.honest_chain()
    inspector = plinux.LinuxInspector(
        proc_root=str(machine.proc), pidfd_alive=lambda fd: True, pin=machine.pin()
    )
    conn = FakePeerConn(10, pidfd=None)
    assert inspector.peer(conn) is None
    verdict = machine.verifier(inspector).verify(conn)
    assert not verdict.allowed


def scan(package: Path, text: str) -> List[Path]:
    """Every .py file under the package folder that carries the text."""
    return [
        path
        for path in sorted(package.rglob("*.py"))
        if text in path.read_text(encoding="utf-8")
    ]


@unix_only
def test_the_creation_time_fallback_is_gone():
    assert "pidfd_supported" not in inspect.signature(plinux.LinuxInspector).parameters
    assert not hasattr(plinux.LinuxInspector(), "has_pidfd")
    package = Path(kpeer.__file__).resolve().parent.parent
    assert scan(package, "pidfd_supported") == []
    assert scan(package, "has_pidfd") == []
    assert "creation time" not in (package / "peer" / "linux.py").read_text(
        encoding="utf-8"
    )
    # The control: the scan can see text that is there.
    assert (package / "peer" / "linux.py") in scan(package, "SO_PEERPIDFD")


@unix_only
def test_the_start_note_no_longer_prints_the_residual():
    notes = kpeer.start_notes(
        plinux.LinuxInspector(proc_root="/nonexistent", pin=FAKE_PIN)
    )
    text = "\n".join(notes)
    assert "R11" not in text
    assert "SO_PEERPIDFD" not in text
