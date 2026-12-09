"""The Darwin peer race: the audit token, read through the stand-in kernel.

The peer is identified by its AUDIT token, so a pid reused between accept and
the reads cannot be mistaken for the sanctioned tool: the token names one pid
version, and every read of the peer goes through the token or is checked
against it. Everything here runs on the stand-in kernel (tests/darwin_fakes.py)
on any host; the real-machine checks live in tests/test_broker.py.
"""

import os
import struct

import pytest

from darwin_fakes import FakeConn, FakeKernel, make_token
from keysteward import peer as kpeer
from keysteward.errors import BrokerError
from keysteward.peer import base as pbase
from keysteward.peer import darwin as pdarwin
from keysteward.peer import none as pnone
from test_broker import write_tool  # noqa: F401

PEER = 10
TOOL = 20


def machine(monkeypatch, short_dir):
    """A served chain: peer (a native program) under the sanctioned tool."""
    tool = write_tool(short_dir)
    kernel = FakeKernel()
    kernel.add(TOOL, str(tool), ppid=1, puniqueid=0)
    kernel.add(
        PEER,
        str(short_dir / "helper"),
        ppid=TOOL,
        puniqueid=kernel.procs[TOOL].uniqueid,
    )
    inspector = kfd_inspector(kernel, monkeypatch)
    verifier = pbase.PeerVerifier(inspector, {"tool": str(tool)}, os.getuid())
    return kernel, verifier


def kfd_inspector(kernel, monkeypatch, **kwargs):
    import darwin_fakes

    return darwin_fakes.make_inspector(kernel, monkeypatch, **kwargs)


def served(verifier) -> bool:
    verdict = verifier.verify(FakeConn(PEER))
    return verdict.allowed and verdict.tool == "tool" and verdict.pid == PEER


def refused_as_pid_race(verifier) -> None:
    verdict = verifier.verify(FakeConn(PEER))
    assert not verdict.allowed
    assert verdict.why == "pid-race"
    assert verdict.pid == PEER


def test_the_sender_is_the_pid_the_token_names(monkeypatch, short_dir):
    _, verifier = machine(monkeypatch, short_dir)
    assert served(verifier)
    _, verifier = machine(monkeypatch, short_dir)
    # The sender's token names pid 99, a pid the stand-in kernel does not hold,
    # so the path read by token fails and the verdict is a pid race.
    verdict = verifier.verify(FakeConn(99))
    assert not verdict.allowed and verdict.why == "pid-race" and verdict.pid == 99
    # The control: the token names the sender's pid, so the chain is served.
    _, verifier = machine(monkeypatch, short_dir)
    assert served(verifier)


def test_token_with_altered_pid_version_is_refused(monkeypatch, short_dir):
    _, verifier = machine(monkeypatch, short_dir)
    assert served(verifier)
    _, verifier = machine(monkeypatch, short_dir)
    # The token claims version 2; the table's process is version 1, so the
    # path-by-token read fails with ESRCH.
    verdict = verifier.verify(FakeConn(PEER, version=2))
    assert not verdict.allowed and verdict.why == "pid-race"


def test_paths_of_the_peer_are_read_through_the_token(monkeypatch, short_dir):
    kernel, verifier = machine(monkeypatch, short_dir)
    assert served(verifier)
    calls = kernel.calls
    token = [i for i, c in enumerate(calls) if c[:2] == ("pidpath_token", PEER)]
    by_pid = [
        i
        for i, c in enumerate(calls)
        if c[1] == PEER and (c[0] == "sysctl" or (c[0] == "pidinfo" and c[2] == 3))
    ]
    # The token path is read before the by-pid reads and again after them.
    assert token and by_pid
    assert token[0] < by_pid[0] and token[-1] > by_pid[-1]
    # proc_pidpath is never called for the peer.
    assert not any(c == ("pidpath", PEER) for c in calls)
    # The ancestor is read by pid.
    assert ("pidpath", TOOL) in calls


def test_peer_unique_id_changing_during_the_reads_is_refused(monkeypatch, short_dir):
    _, verifier = machine(monkeypatch, short_dir)
    assert served(verifier)
    kernel, verifier = machine(monkeypatch, short_dir)
    tool_uniqueid = kernel.procs[TOOL].uniqueid

    def swap_peer():
        # Another process took the pid: a new uniqueid, same token words.
        kernel.add(
            PEER,
            kernel.procs[PEER].path,
            ppid=TOOL,
            uniqueid=kernel.procs[PEER].uniqueid + 7000,
            puniqueid=tool_uniqueid,
        )

    kernel.hooks[("sysctl", PEER, 1)] = swap_peer
    refused_as_pid_race(verifier)


def test_peer_token_path_changing_is_refused(monkeypatch, short_dir):
    _, verifier = machine(monkeypatch, short_dir)
    assert served(verifier)
    kernel, verifier = machine(monkeypatch, short_dir)

    def move_peer():
        kernel.procs[PEER].path = str(short_dir / "elsewhere")

    kernel.hooks[("pidpath_token", PEER, 1)] = move_peer
    refused_as_pid_race(verifier)


def test_a_failed_repeat_token_read_is_refused_as_pid_race(monkeypatch, short_dir):
    _, verifier = machine(monkeypatch, short_dir)
    assert served(verifier)
    kernel, verifier = machine(monkeypatch, short_dir)
    kernel.fail("pidpath_token", PEER, nth=2)
    refused_as_pid_race(verifier)


def test_a_failed_repeat_unique_id_read_is_refused_as_pid_race(monkeypatch, short_dir):
    _, verifier = machine(monkeypatch, short_dir)
    assert served(verifier)
    kernel, verifier = machine(monkeypatch, short_dir)
    # Call order for the peer: pidinfo 17, pidinfo 3, sysctl x2, pidinfo 17;
    # pidinfo is counted across both flavors, so the repeat read is the third.
    kernel.fail("pidinfo", PEER, nth=3)
    refused_as_pid_race(verifier)


def test_a_failure_of_the_first_by_pid_reads_is_unreadable_not_a_race(
    monkeypatch, short_dir
):
    _, verifier = machine(monkeypatch, short_dir)
    assert served(verifier)
    kernel, verifier = machine(monkeypatch, short_dir)
    kernel.fail("sysctl", PEER)
    verdict = verifier.verify(FakeConn(PEER))
    assert not verdict.allowed
    assert verdict.why != "pid-race"


def test_a_by_pid_failure_with_a_changed_identity_is_a_race_for_the_peer(
    monkeypatch, short_dir
):
    _, verifier = machine(monkeypatch, short_dir)
    assert served(verifier)
    kernel, verifier = machine(monkeypatch, short_dir)
    tool_uniqueid = kernel.procs[TOOL].uniqueid

    def swap_peer():
        # Another process took the pid while the by-pid arguments read failed.
        kernel.add(
            PEER,
            kernel.procs[PEER].path,
            ppid=TOOL,
            uniqueid=kernel.procs[PEER].uniqueid + 7000,
            puniqueid=tool_uniqueid,
        )

    kernel.fail("sysctl", PEER)
    # The failure and the swap happen on the same first sysctl call.
    kernel.hooks[("sysctl", PEER, 1)] = swap_peer
    refused_as_pid_race(verifier)
    # The control: the failure alone leaves the identity stable, so the
    # verdict is unreadable, not a race.
    kernel, verifier = machine(monkeypatch, short_dir)
    kernel.fail("sysctl", PEER)
    verdict = verifier.verify(FakeConn(PEER))
    assert not verdict.allowed
    assert verdict.why != "pid-race"


def test_a_by_pid_failure_with_a_changed_identity_is_a_race_for_an_ancestor(
    monkeypatch, short_dir
):
    _, verifier = machine(monkeypatch, short_dir)
    assert served(verifier)
    kernel, verifier = machine(monkeypatch, short_dir)

    def swap_tool():
        kernel.replace(TOOL, kernel.procs[TOOL].path)

    kernel.fail("sysctl", TOOL)
    kernel.hooks[("sysctl", TOOL, 1)] = swap_tool
    refused_as_pid_race(verifier)
    # The control: the failure alone leaves the identity stable, so the
    # verdict is unreadable, not a race.
    kernel, verifier = machine(monkeypatch, short_dir)
    kernel.fail("sysctl", TOOL)
    verdict = verifier.verify(FakeConn(PEER))
    assert not verdict.allowed
    assert verdict.why != "pid-race"


@pytest.mark.parametrize(
    "holder, symbol",
    [
        ("libproc", "proc_pidpath_audittoken"),
        ("libproc", "proc_pidinfo"),
        ("libproc", "proc_pidpath"),
        ("libc", "sysctl"),
    ],
)
def test_missing_symbol_refuses_the_layer_and_names_it(
    monkeypatch, short_dir, holder, symbol
):
    kernel, _ = machine(monkeypatch, short_dir)
    monkeypatch.delattr(type(getattr(kernel, holder)), symbol)
    with pytest.raises(BrokerError) as exc:
        kfd_inspector(kernel, monkeypatch)
    assert symbol in str(exc.value)


def test_the_layer_builds_no_socket_to_probe(monkeypatch, short_dir):
    kernel, _ = machine(monkeypatch, short_dir)

    def no_socket(*args, **kwargs):
        raise AssertionError("no socket")

    monkeypatch.setattr("socket.socketpair", no_socket)
    assert kfd_inspector(kernel, monkeypatch) is not None


def test_a_sender_with_another_users_token_is_refused(monkeypatch, short_dir):
    _, verifier = machine(monkeypatch, short_dir)
    assert served(verifier)
    _, verifier = machine(monkeypatch, short_dir)
    # The token names another user's effective uid, so nobody is served.
    verdict = verifier.verify(FakeConn(PEER, uid=os.getuid() + 1))
    assert not verdict.allowed


def test_a_token_that_is_not_32_bytes_names_no_peer(monkeypatch, short_dir):
    kernel, _ = machine(monkeypatch, short_dir)
    inspector = kfd_inspector(kernel, monkeypatch)
    assert inspector.peer(FakeConn(PEER, token=b"short")) is None


def test_the_read_helpers_return_what_the_kernel_reports(monkeypatch, short_dir):
    kernel, _ = machine(monkeypatch, short_dir)
    inspector = kfd_inspector(kernel, monkeypatch)
    peer_path = kernel.procs[PEER].path
    words = struct.unpack("=8I", FakeConn(PEER).token)
    assert inspector.path_of_token(words) == peer_path
    assert inspector.path_of_token(struct.unpack("=8I", make_token(PEER, 2))) is None
    assert inspector.argv_of(PEER) == kernel.procs[PEER].argv
    assert inspector.argv_of(4242) is None


def test_make_inspector_refuses_when_the_layer_cannot_start(monkeypatch, short_dir):
    kernel, _ = machine(monkeypatch, short_dir)
    for exc in (
        OSError(24, "Too many open files"),
        AttributeError("no symbol"),
        ValueError("bad layout"),
    ):

        def broken(*args, _exc=exc, **kwargs):
            raise _exc

        monkeypatch.setattr(kpeer, "DarwinInspector", broken)
        inspector = kpeer.make_inspector("darwin", frozenset({"darwin"}))
        assert isinstance(inspector, pnone.NoInspector)
        assert inspector.refusal_why == "inspector"
        assert type(exc).__name__ in inspector.reason
        assert inspector.reason.endswith("; refusing to serve")


def test_make_inspector_reports_a_broken_darwin_layer(monkeypatch, short_dir):
    def broken(*args, **kwargs):
        raise BrokerError("proc_pidpath_audittoken is missing")

    monkeypatch.setattr(kpeer, "DarwinInspector", broken)
    inspector = kpeer.make_inspector("darwin", frozenset({"darwin"}))
    assert isinstance(inspector, pnone.NoInspector)
    assert "proc_pidpath_audittoken" in inspector.reason
    assert inspector.refusal_why == "symbol"
    # The control: with the layer intact a working inspector is constructed.
    kernel, _ = machine(monkeypatch, short_dir)
    assert isinstance(kfd_inspector(kernel, monkeypatch), pdarwin.DarwinInspector)
