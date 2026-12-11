"""On macOS no socket carries the request: no file, no listener, no fallback."""

from __future__ import annotations

import os
import socket
import subprocess
import threading

import pytest

from keysteward import client, client_mach
from mach_support import permissive_client_argv
from old_names import OLD_VARIABLE_PREFIX
from test_broker import SENTINEL, mac_only

pytestmark = [mac_only]


@pytest.fixture
def instance(short_dir, monkeypatch) -> str:
    path = str(short_dir / "x" / "b.sock")
    monkeypatch.setenv("KEYSTEWARD_SOCKET", path)
    return path


class StandInListener:
    """A Unix listener bound at a path; answers ok to every caller and counts them."""

    def __init__(self, path: str) -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.path = path
        self.connections = 0
        self.live = True
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(path)
        self.sock.listen(4)
        self.sock.settimeout(0.1)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while self.live:
            try:
                conn, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            self.connections += 1
            try:
                conn.sendall(b'{"ok": true, "value": "stand-in"}\n')
            finally:
                conn.close()

    def close(self) -> None:
        self.live = False
        self.thread.join(timeout=5)
        self.sock.close()
        try:
            os.unlink(self.path)
        except OSError:
            pass


def unix_sockets(pid: int) -> str:
    done = subprocess.run(
        ["lsof", "-nP", "-a", "-p", str(pid), "-U"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    # lsof exits 1 when it lists nothing; that is not an error here.
    return done.stdout


def test_a_started_service_leaves_no_socket_file_and_no_unix_listener(
    mach_setup, instance
):
    mach_setup(path=instance, get_services=("gamma",))
    assert not os.path.exists(instance)
    folder = os.path.dirname(instance)
    assert os.listdir(folder) == [os.path.basename(instance) + ".lock"]
    # The service runs in this process.
    assert instance not in unix_sockets(os.getpid())
    control = StandInListener(os.path.join(folder, "control.sock"))
    try:
        assert "control.sock" in unix_sockets(os.getpid())
    finally:
        control.close()


def test_a_listener_at_the_old_path_is_never_used_while_the_service_runs(
    mach_setup, instance
):
    mach_setup(path=instance, get_services=("gamma",))
    listener = StandInListener(instance)
    try:
        value = client_mach.fetch("gamma", check=lambda words: None)
        assert value == f"{SENTINEL}-gamma"
        assert listener.connections == 0
    finally:
        listener.close()


def test_a_listener_at_the_old_path_is_never_used_when_the_service_is_gone(
    mach_setup, instance
):
    setup = mach_setup(path=instance, get_services=("gamma",))
    setup.stop()
    listener = StandInListener(instance)
    try:
        with pytest.raises(RuntimeError) as raised:
            client_mach.fetch("gamma", check=lambda words: None)
        assert str(raised.value).split("\n")[0] == client.START_HINT
        env = {
            name: value
            for name, value in os.environ.items()
            if not name.startswith(OLD_VARIABLE_PREFIX)
        }
        env["KEYSTEWARD_SOCKET"] = instance
        done = subprocess.run(
            permissive_client_argv("gamma"),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert done.returncode != 0
        assert done.stdout == ""
        assert "stand-in" not in done.stderr
        assert listener.connections == 0
    finally:
        listener.close()
