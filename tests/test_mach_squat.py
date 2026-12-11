"""A name held by another process is refused by the server and by the client's check."""

from __future__ import annotations

import os
import subprocess
import sys
import threading

import pytest

from keysteward import client_mach
from keysteward.errors import BrokerError
from mach_support import PRELUDE, RawClient, record_broker

mac_only = pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")
pytestmark = [mac_only]

# The holder takes the name, prints one line, then answers every message
# with the hello answer until its stdin closes.
HOLD = r"""
import json, sys, threading
live = [True]
threading.Thread(
    target=lambda: (sys.stdin.read(), live.__setitem__(0, False)), daemon=True
).start()
kr, port = kernel.check_in(sys.argv[1])
port = port if not kr else kernel.new_port(16, send_right=True)
if kr and kernel.register(sys.argv[1], port):
    sys.exit(3)
print("up", flush=True)
body = (json.dumps({"ok": True, "v": 3}) + chr(10)).encode()
while live[0]:
    got = kernel.receive(port, 200)
    if not isinstance(got, mach.Received):
        continue
    right = got.take_reply()
    got.destroy()
    if right:
        out = mach.Outgoing(dest=right, dest_right=mach.MOVE_SEND_ONCE,
            msg_id=mach.MSG_ANSWER, body=body)
        kernel.send(out, 2000)
"""


def holder(name: str) -> subprocess.Popen:
    """A child process that holds the service name and answers hello."""
    return subprocess.Popen(
        [sys.executable, "-I", "-c", PRELUDE + HOLD, name],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )


def wait_up(child: subprocess.Popen) -> None:
    """The one line the holder prints once it holds the name, bounded."""
    line = []
    read = threading.Thread(target=lambda: line.append(child.stdout.readline()))
    read.daemon = True
    read.start()
    read.join(10.0)
    if not line or line[0].strip() != "up":
        pytest.skip("this session cannot hold a service name")


def stop_holder(child: subprocess.Popen) -> None:
    """Closes the holder's stdin, then waits for it, bounded."""
    if child.stdin:
        child.stdin.close()
    child.terminate()
    try:
        child.wait(timeout=10)
    except subprocess.TimeoutExpired:
        child.kill()
    child.wait(timeout=10)
    if child.stdout:
        child.stdout.close()


def held(mach_setup, monkeypatch, tmp_path) -> tuple:
    """A setup whose name a holder keeps, with the state home pointed away."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    setup = mach_setup(start=False)
    child = holder(setup.server.name)
    wait_up(child)
    return setup, child


def test_a_name_held_by_another_process_refuses_the_server_at_start(
    mach_setup, monkeypatch, tmp_path
):
    setup, child = held(mach_setup, monkeypatch, tmp_path)
    try:
        with pytest.raises(BrokerError) as raised:
            setup.server.acquire()
            setup.server.bind()
        assert setup.server.name in str(raised.value)
        # The name still answers for the holder, so the server never took it.
        client = RawClient(setup.server.name)
        try:
            assert client.hello() == {"ok": True, "v": 3}
        finally:
            client.close()
    finally:
        stop_holder(child)


def test_the_default_check_refuses_a_squatter_by_pid(mach_setup, monkeypatch, tmp_path):
    setup, child = held(mach_setup, monkeypatch, tmp_path)
    try:
        # The pid file names this test process, not the holder.
        record_broker(os.environ, os.getpid())
        monkeypatch.setenv("KEYSTEWARD_SOCKET", setup.path)
        with pytest.raises(RuntimeError) as raised:
            client_mach.fetch("ALPHA_API_KEY", check=client_mach.default_check())
        assert "(pid)" in str(raised.value)
    finally:
        stop_holder(child)


def test_the_default_check_refuses_a_holder_running_another_command(
    mach_setup, monkeypatch, tmp_path
):
    setup, child = held(mach_setup, monkeypatch, tmp_path)
    try:
        # The pid and the exe path are the holder's own; the recorded command
        # is not a daemon command line, so the check refuses it.
        record_broker(os.environ, child.pid)
        monkeypatch.setenv("KEYSTEWARD_SOCKET", setup.path)
        with pytest.raises(RuntimeError) as raised:
            client_mach.fetch("ALPHA_API_KEY", check=client_mach.default_check())
        assert "(command)" in str(raised.value)
    finally:
        stop_holder(child)
