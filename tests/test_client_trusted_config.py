"""The client reads a config's `socket` field only through the broker's own trusted read.

The broker refuses a config that another account can write or that is not owned by
its user. A client that obeyed the same file would connect to whatever socket it
names, so the client must refuse exactly what the broker refuses, with the same
reason, and must never fall back to the default for a file it refused.
"""

import os
import socket
import tempfile
import threading
import time
from pathlib import Path
from typing import Iterator, Tuple

import pytest

from keysteward import cli, client, client_request, family
from keysteward import config as cfg
from keysteward.errors import BrokerError, ClientError
from old_names import OLD_PATH_VARIABLES
from test_broker import write_config

PREFIX = "keysteward config unusable: "


@pytest.fixture
def world(monkeypatch) -> Iterator[Path]:
    """A short private folder, the Unix transport, and no path variable set."""
    with tempfile.TemporaryDirectory(dir="/tmp") as raw:
        root = Path(raw).resolve()
        for label in ("CONFIG", "SOCKET", "LOG", "STATUS"):
            monkeypatch.delenv(f"KEYSTEWARD_{label}", raising=False)
        for name in OLD_PATH_VARIABLES:
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv("XDG_CONFIG_HOME", str(root / "xdg"))
        monkeypatch.setenv("XDG_STATE_HOME", str(root / "state"))
        monkeypatch.setattr(cfg, "PLATFORM", "linux")
        yield root


class Listener:
    """A socket nothing may connect to. It counts and drops any connection at once."""

    def __init__(self, path: Path) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(str(path))
        self.sock.listen(4)
        self.connections = 0
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            conn.close()

    def __enter__(self) -> "Listener":
        return self

    def __exit__(self, *exc: object) -> None:
        self.sock.close()
        self._thread.join(2)


def listener(path: Path) -> Listener:
    return Listener(path)


def nothing_connected(sock: Listener) -> bool:
    time.sleep(0.2)  # a connect made before this call would have been counted by now
    return sock.connections == 0


def untrusted_group_writable_file(root: Path, socket_file: Path) -> Path:
    folder = root / "a"
    folder.mkdir(mode=0o700)
    path = write_config(folder, socket=str(socket_file))
    path.chmod(0o660)
    return path


def untrusted_group_writable_parent(root: Path, socket_file: Path) -> Path:
    folder = root / "b"
    folder.mkdir(mode=0o700)
    path = write_config(folder, socket=str(socket_file))
    folder.chmod(0o770)
    return path


def untrusted_symlink(root: Path, socket_file: Path) -> Path:
    bad = root / "c-real"
    bad.mkdir(mode=0o700)
    write_config(bad, socket=str(socket_file))
    bad.chmod(0o770)
    good = root / "c-link"
    good.mkdir(mode=0o700)
    link = good / "config.toml"
    link.symlink_to(bad / "config.toml")
    return link


UNTRUSTED = [
    untrusted_group_writable_file,
    untrusted_group_writable_parent,
    untrusted_symlink,
]


def one_untrusted_config(world, monkeypatch, make) -> Tuple[Path, Listener]:
    sock_path = world / "s.sock"
    sock = listener(sock_path)
    path = make(world, sock_path)
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(path))
    return path, sock


@pytest.mark.parametrize("make", UNTRUSTED)
def test_the_client_refuses_the_config_the_broker_refuses_with_the_same_reason(
    world, monkeypatch, make
):
    path, sock = one_untrusted_config(world, monkeypatch, make)
    with sock:
        with pytest.raises(BrokerError) as broker:
            cfg.load_config(str(path))
        with pytest.raises(RuntimeError) as seen:
            client.socket_path()
        assert str(seen.value) == PREFIX + str(broker.value)
        assert nothing_connected(sock)


@pytest.mark.parametrize("make", UNTRUSTED)
def test_get_connects_to_nothing_a_refused_config_names(world, monkeypatch, make):
    _, sock = one_untrusted_config(world, monkeypatch, make)
    with sock:
        with pytest.raises(RuntimeError, match=PREFIX):
            client.fetch("openai")
        assert nothing_connected(sock)


@pytest.mark.parametrize("make", UNTRUSTED)
def test_request_connects_to_nothing_a_refused_config_names(world, monkeypatch, make):
    _, sock = one_untrusted_config(world, monkeypatch, make)
    with sock:
        with pytest.raises(ClientError, match=PREFIX):
            client_request.send("openai", "GET", "/v1/models")
        assert nothing_connected(sock)


def test_a_config_owned_by_someone_else_is_refused(world, monkeypatch):
    other = Path("/etc/hosts")
    if os.getuid() == 0 or not other.exists() or other.stat().st_uid == os.getuid():
        pytest.skip("needs a file this user does not own, in folders it cannot write")
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(other))
    with pytest.raises(RuntimeError) as seen:
        client.socket_path()
    assert str(seen.value).startswith(PREFIX)
    assert "must be owned by this user" in str(seen.value)


def test_a_trusted_config_still_names_the_socket(world, monkeypatch):
    folder = world / "ok"
    folder.mkdir(mode=0o700)
    path = write_config(folder, socket=str(world / "named.sock"))
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(path))
    assert client.socket_path() == str(world / "named.sock")
    loaded = cfg.load_config(str(path))
    assert client.socket_path() == cfg.socket_path(loaded)


def test_a_missing_config_falls_back_to_the_default(world, monkeypatch):
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(world / "none" / "config.toml"))
    assert client.socket_path() == cfg.default_socket_path()


def test_a_present_config_that_will_not_parse_is_a_refusal_not_a_fallback(
    world, monkeypatch
):
    folder = world / "bad"
    folder.mkdir(mode=0o700)
    path = folder / "config.toml"
    path.write_text("this is = = not toml")
    path.chmod(0o600)
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(path))
    with pytest.raises(RuntimeError, match=PREFIX + ".*is not valid TOML"):
        client.socket_path()


def test_a_present_config_that_cannot_be_read_is_a_refusal_not_a_fallback(
    world, monkeypatch
):
    if os.getuid() == 0:
        pytest.skip("root can read any file")
    folder = world / "locked"
    folder.mkdir(mode=0o700)
    path = write_config(folder)
    path.chmod(0)
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(path))
    with pytest.raises(RuntimeError, match=PREFIX + "cannot read config"):
        client.socket_path()


def test_a_socket_variable_reads_no_config(world, monkeypatch):
    _, sock = one_untrusted_config(world, monkeypatch, untrusted_group_writable_file)
    with sock:
        monkeypatch.setenv("KEYSTEWARD_SOCKET", str(world / "variable.sock"))

        def no_read(*args, **kwargs):
            pytest.fail("a config was read although a variable named the socket")

        monkeypatch.setattr(cfg, "read_trusted_config", no_read)
        monkeypatch.setattr(client, "read_config_file", no_read)
        assert client.socket_path() == str(world / "variable.sock")


def test_the_windows_client_is_unchanged(monkeypatch):
    seen = []

    def spy(path):
        seen.append(path)
        raise FileNotFoundError(path)

    monkeypatch.setattr(cfg, "PLATFORM", "win32")
    monkeypatch.setattr(client, "read_config_file", spy)
    monkeypatch.setattr(
        cfg, "read_trusted_config", lambda *a, **k: pytest.fail("the trusted read ran")
    )
    monkeypatch.delenv("KEYSTEWARD_SOCKET", raising=False)
    assert client.socket_path() == cfg.default_socket_path()
    assert len(seen) == 1


@pytest.mark.parametrize("make", UNTRUSTED)
def test_status_does_not_show_a_socket_the_client_refuses(world, monkeypatch, make):
    path, sock = one_untrusted_config(world, monkeypatch, make)
    with sock:
        choice = cli._lenient_socket_choice(family.resolve())
        assert choice.origin != "config"
        assert str(world / "s.sock") not in choice.value
