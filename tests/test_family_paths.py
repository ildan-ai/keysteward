"""The file families, the variables and who agrees with whom about the paths."""

import contextlib
import os
import socket
import sys
from pathlib import Path

import pytest

from keysteward import cli, client, daemon, family, mach
from keysteward import config as cfg
from keysteward.errors import NotRunning
from test_broker import write_config

LABELS = ("config", "socket", "status", "log")
OLD = {"folder": "key-broker", "socket": "broker.sock", "log": "key-broker.log"}
NEW = {"folder": "keysteward", "socket": "keysteward.sock", "log": "keysteward.log"}


class Stopped(Exception):
    """Raised by the stand-in launch, as tests/test_start_paths.py does."""


@pytest.fixture
def xdg(tmp_path, monkeypatch):
    """Isolated config and state folders and no path variable set."""
    for label in LABELS:
        for prefix in ("KEYSTEWARD", "KEY_BROKER"):
            monkeypatch.delenv(f"{prefix}_{label.upper()}", raising=False)
    monkeypatch.delenv("KEYSTEWARD_READY_FD", raising=False)
    monkeypatch.delenv("KEY_BROKER_READY_FD", raising=False)
    monkeypatch.delenv("CLAUDECODE", raising=False)
    monkeypatch.delenv("OPENCODE", raising=False)
    config_home = tmp_path / "config"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_home))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    return config_home, tmp_path / "state"


def defaults(state_home, family_table):
    """The default paths of one family, as the spec names them."""
    state = Path(state_home) / family_table["folder"]
    log = (
        Path.home() / "Library" / "Logs" / family_table["log"]
        if sys.platform == "darwin"
        else state / family_table["log"]
    )
    return {
        "state": str(state),
        "socket": str(state / "run" / family_table["socket"]),
        "log": str(log),
        "status": str(state / "status"),
        "pid": str(state / "pid"),
    }


def as_paths(res):
    """The resolution's paths as plain strings."""
    return {
        "state": res.state,
        "socket": res.socket.value,
        "log": res.log.value,
        "status": res.status.value,
        "pid": res.pid,
    }


def plant(config_home, folder):
    (config_home / folder).mkdir(parents=True)
    return write_config(config_home / folder)


def run_check(capsys):
    code = cli.check()
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def check_socket_line(out):
    line = next(line for line in out.splitlines() if line.startswith("  socket: "))
    return line[len("  socket: ") :].rsplit(" (", 1)[0]


# --------------------------- the family table ------------------------------


@pytest.mark.parametrize(
    ("which", "family_name"),
    [("old", "old"), ("new", "new"), ("both", "new"), ("none", "new")],
)
def test_the_family_table(xdg, capsys, which, family_name):
    config_home, state_home = xdg
    table = OLD if family_name == "old" else NEW
    if which in ("old", "both"):
        plant(config_home, OLD["folder"])
    if which in ("new", "both"):
        plant(config_home, NEW["folder"])
    res = family.resolve()
    assert res.family == family_name
    assert res.config.origin == "default" and res.config.name is None
    assert as_paths(res) == defaults(state_home, table)
    for label in ("socket", "log", "status"):
        assert getattr(res, label).origin == "default"
    if which == "none":
        code, _, err = run_check(capsys)
        assert code == 1
        assert f"no config file at {res.config.value}" in err


def test_both_names_of_a_variable_set_and_differing(xdg, monkeypatch, tmp_path):
    for label in LABELS:
        monkeypatch.setenv(
            f"KEYSTEWARD_{label.upper()}", str(tmp_path / f"new-{label}")
        )
        monkeypatch.setenv(
            f"KEY_BROKER_{label.upper()}", str(tmp_path / f"old-{label}")
        )
    res = family.resolve()
    assert res.conflicts == LABELS
    for label in LABELS:
        choice = getattr(res, label)
        assert choice.origin == "new" and choice.name == f"KEYSTEWARD_{label.upper()}"


def test_an_empty_value_counts_as_unset(xdg, monkeypatch, tmp_path):
    monkeypatch.setenv("KEYSTEWARD_SOCKET", "")
    monkeypatch.setenv("KEY_BROKER_SOCKET", str(tmp_path / "fb.sock"))
    choice = family.resolve().socket
    assert choice.value == str(tmp_path / "fb.sock") and choice.origin == "fallback"


# --------------------------- one path at a time ----------------------------


def test_a_variable_moves_one_path_only(xdg, monkeypatch, capsys):
    config_home, state_home = xdg
    plant(config_home, OLD["folder"])
    moved = str(config_home / "moved.sock")
    monkeypatch.setenv("KEYSTEWARD_SOCKET", moved)
    res = family.resolve()
    assert res.family == "old"
    assert res.socket.value == moved and res.socket.origin == "new"
    assert res.config.origin == "default"
    assert res.state == str(state_home / "key-broker")
    _, out, _ = run_check(capsys)
    assert "family: old" in out
    assert f"socket: {moved} (new: KEYSTEWARD_SOCKET)" in out


@pytest.mark.parametrize(
    ("prefix", "origin"), [("KEYSTEWARD", "new"), ("KEY_BROKER", "fallback")]
)
def test_each_variable_alone_sets_its_path(xdg, monkeypatch, tmp_path, prefix, origin):
    for label in LABELS:
        value = str(tmp_path / f"{label}.named")
        monkeypatch.setenv(f"{prefix}_{label.upper()}", value)
        choice = getattr(family.resolve(), label)
        assert choice.value == value and choice.origin == origin
        assert choice.name == f"{prefix}_{label.upper()}"


def test_no_default_is_combined_across_families(xdg):
    config_home, state_home = xdg
    plant(config_home, OLD["folder"])
    (state_home / NEW["folder"]).mkdir(parents=True)
    res = family.resolve()
    assert res.family == "old"
    assert as_paths(res) == defaults(state_home, OLD)


def test_the_reverse_mix_is_also_not_combined(xdg):
    config_home, state_home = xdg
    plant(config_home, NEW["folder"])
    (state_home / OLD["folder"]).mkdir(parents=True)
    res = family.resolve()
    assert res.family == "new"
    assert as_paths(res) == defaults(state_home, NEW)


# --------------------- client, config and check agree ----------------------


@pytest.mark.parametrize("config_side", ["old", "new", "none"])
@pytest.mark.parametrize("name", ["KEY_BROKER_CONFIG", "KEYSTEWARD_CONFIG"])
def test_client_config_and_check_agree(xdg, monkeypatch, capsys, name, config_side):
    config_home, _ = xdg
    path = None
    if config_side != "none":
        folder = OLD["folder"] if config_side == "old" else NEW["folder"]
        path = plant(config_home, folder)
        monkeypatch.setenv(name, str(path))
    client_path = client.socket_path()
    if path is not None:
        loaded = cfg.load_config(str(path))
        assert client_path == cfg.socket_path(loaded)
        assert mach.service_name(client_path) == mach.service_name(
            cfg.socket_path(loaded)
        )
    _, out, _ = run_check(capsys)
    assert client_path == check_socket_line(out)


@pytest.mark.parametrize(
    "which", ["KEY_BROKER_SOCKET", "KEYSTEWARD_SOCKET", "both", "neither"]
)
def test_the_socket_variable_keeps_everyone_equal(
    xdg, monkeypatch, capsys, tmp_path, which
):
    plant(xdg[0], NEW["folder"])
    value = str(tmp_path / "chosen.sock")
    if which in ("KEY_BROKER_SOCKET", "both"):
        monkeypatch.setenv("KEY_BROKER_SOCKET", value)
    if which in ("KEYSTEWARD_SOCKET", "both"):
        monkeypatch.setenv("KEYSTEWARD_SOCKET", value)
    loaded = cfg.load_config(str(xdg[0] / NEW["folder"] / "config.toml"))
    assert client.socket_path() == cfg.socket_path(loaded)
    _, out, _ = run_check(capsys)
    assert client.socket_path() == check_socket_line(out)


@pytest.mark.parametrize(
    "which", ["KEY_BROKER_SOCKET", "KEYSTEWARD_SOCKET", "both", "neither"]
)
def test_a_config_socket_field_keeps_everyone_equal(
    xdg, monkeypatch, capsys, tmp_path, which
):
    config_home, _ = xdg
    value = str(tmp_path / "from-file.sock")
    for folder in (OLD["folder"], NEW["folder"]):
        (config_home / folder).mkdir(parents=True)
        write_config(config_home / folder, socket=value)
    for name in ("KEY_BROKER_CONFIG", "KEYSTEWARD_CONFIG"):
        monkeypatch.delenv(name, raising=False)
    old_path = config_home / OLD["folder"] / "config.toml"
    monkeypatch.setenv("KEY_BROKER_CONFIG", str(old_path))
    assert client.socket_path() == value
    _, out, _ = run_check(capsys)
    assert check_socket_line(out) == value
    new_path = config_home / NEW["folder"] / "config.toml"
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(new_path))
    monkeypatch.delenv("KEY_BROKER_CONFIG")
    assert client.socket_path() == value
    _, out, _ = run_check(capsys)
    assert check_socket_line(out) == value


def test_the_service_names_differ_between_the_families(xdg):
    _, state_home = xdg
    old = str(state_home / OLD["folder"] / "run" / OLD["socket"])
    new = str(state_home / NEW["folder"] / "run" / NEW["socket"])
    assert mach.service_name(old) != mach.service_name(new)


def test_the_client_tries_one_path_only(xdg, monkeypatch, tmp_path):
    config_home, state_home = xdg
    plant(config_home, OLD["folder"])
    new_socket = state_home / NEW["folder"] / "run" / NEW["socket"]
    new_socket.parent.mkdir(parents=True)
    new_socket.write_text("")
    tried = []

    def record(self, address):
        tried.append(address if isinstance(address, str) else address[0])
        raise ConnectionRefusedError(111, "refused")

    monkeypatch.setattr(cfg, "PLATFORM", "linux")
    monkeypatch.setattr(socket.socket, "connect", record)
    with pytest.raises(NotRunning):
        client.fetch("ALPHA_API_KEY")
    assert tried == [str(state_home / OLD["folder"] / "run" / OLD["socket"])]


# ------------------------------- named paths -------------------------------


def refuse_launch():
    """A stand-in launch that must never be reached."""
    raise AssertionError("start must not launch")


def test_an_untrusted_named_socket_folder_is_refused(
    xdg, monkeypatch, capsys, tmp_path
):
    config_home, _ = xdg
    plant(config_home, OLD["folder"])
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o770)
    monkeypatch.setenv("KEYSTEWARD_SOCKET", str(shared / "s.sock"))
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    monkeypatch.setattr(cli, "_launch", lambda paths: refuse_launch())
    assert cli.start() == 1
    assert not (shared / "s.sock").exists()
    err = capsys.readouterr().err
    assert "KEYSTEWARD_SOCKET" in err
    assert cli.check() == 1
    assert "KEYSTEWARD_SOCKET" in capsys.readouterr().err


def test_a_named_socket_that_is_a_link_is_refused(xdg, monkeypatch, capsys, tmp_path):
    config_home, state_home = xdg
    plant(config_home, NEW["folder"])
    state_home.mkdir(parents=True, exist_ok=True)
    (tmp_path / "victim").write_text("")
    link = state_home / "link.sock"
    link.symlink_to(tmp_path / "victim")
    monkeypatch.setenv("KEYSTEWARD_SOCKET", str(link))
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    monkeypatch.setattr(cli, "_launch", lambda paths: refuse_launch())
    assert cli.start() == 1
    assert cli.check() == 1


def test_a_trusted_named_socket_is_written_as_named(xdg, monkeypatch, capsys):
    config_home, state_home = xdg
    plant(config_home, NEW["folder"])
    named = str(state_home / "plain.sock")
    monkeypatch.setenv("KEYSTEWARD_SOCKET", named)
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    handed = {}

    def launch(paths):
        handed.update(paths)
        raise Stopped

    monkeypatch.setattr(cli, "_launch", launch)
    with pytest.raises(Stopped):
        cli.start()
    assert handed["socket"] == named


# ------------------------------- start and stop ----------------------------


def test_start_in_the_old_family_touches_only_old_files(xdg, monkeypatch, capsys):
    config_home, state_home = xdg
    config = plant(config_home, OLD["folder"])
    before = config.read_bytes()
    mtime = config.stat().st_mtime_ns
    monkeypatch.setenv("KEY_BROKER_CONFIG", str(config))
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    handed = {}

    def launch(paths):
        handed.update(paths)
        raise Stopped

    monkeypatch.setattr(cli, "_launch", launch)
    with pytest.raises(Stopped):
        cli.start()
    old_state = str(state_home / OLD["folder"])
    assert handed["state"] == old_state
    assert handed["log"].endswith(OLD["log"])
    assert handed["status"] == os.path.join(old_state, "status")
    assert handed["pid"] == os.path.join(old_state, "pid")
    assert config.read_bytes() == before
    assert config.stat().st_mtime_ns == mtime
    assert not (state_home / NEW["folder"]).exists()
    assert not (config_home / NEW["folder"]).exists()


def test_start_in_the_new_family_creates_nothing_under_the_old_names(
    xdg, monkeypatch, capsys
):
    config_home, state_home = xdg
    config = plant(config_home, NEW["folder"])
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(config))
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    handed = {}

    def launch(paths):
        handed.update(paths)
        raise Stopped

    monkeypatch.setattr(cli, "_launch", launch)
    with pytest.raises(Stopped):
        cli.start()
    new_state = str(state_home / NEW["folder"])
    assert handed["state"] == new_state
    assert handed["socket"] == os.path.join(new_state, "run", NEW["socket"])
    assert not (state_home / OLD["folder"]).exists()
    assert not (config_home / OLD["folder"]).exists()


def test_stop_with_an_old_pid_file_removes_only_that_file(xdg, monkeypatch, capsys):
    config_home, state_home = xdg
    plant(config_home, OLD["folder"])
    old_state = state_home / OLD["folder"]
    old_state.mkdir(parents=True)
    pid_file = old_state / "pid"
    pid_file.write_text("999999999\nstarted\ncommand\n")
    guard_new = state_home / NEW["folder"] / "pid"
    guard_new.parent.mkdir(parents=True)
    guard_new.write_text("keep")
    old_path = config_home / OLD["folder"] / "config.toml"
    monkeypatch.setenv("KEY_BROKER_CONFIG", str(old_path))
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    cli.stop()
    assert not pid_file.exists()
    assert guard_new.read_text() == "keep"
    assert not (config_home / NEW["folder"]).exists()


# --------------------------------- Windows ---------------------------------


def test_windows_keeps_its_fixed_names(xdg, monkeypatch):
    monkeypatch.setenv("ProgramData", "C:\\ProgramData")
    res = family.resolve(platform="win32")
    assert res.family == "new"
    assert res.config.value == "C:\\ProgramData\\keysteward\\config.toml"
    assert res.state == "C:\\ProgramData\\keysteward\\state"
    assert res.socket.value == "\\\\.\\pipe\\keysteward"
    assert res.socket.origin == "default"


def test_windows_reads_the_fallback_variable(xdg, monkeypatch):
    monkeypatch.setenv("KEY_BROKER_SOCKET", "\\\\.\\pipe\\from-fallback")
    assert family.resolve(platform="win32").socket.value == "\\\\.\\pipe\\from-fallback"
    assert family.resolve(platform="win32").socket.origin == "fallback"
    monkeypatch.setenv("KEYSTEWARD_SOCKET", "\\\\.\\pipe\\from-new")
    choice = family.resolve(platform="win32").socket
    assert choice.value == "\\\\.\\pipe\\from-new" and choice.origin == "new"


# ----------------------------- the ready handshake -------------------------


def test_the_daemon_environment_sets_only_the_new_ready_name():
    env = cli.daemon_environment({"PATH": "/x", "KEY_BROKER_READY_FD": "7"}, "9")
    assert env["KEYSTEWARD_READY_FD"] == "9"
    assert "KEY_BROKER_READY_FD" not in env


def test_the_daemon_reads_and_pops_only_the_new_ready_name(xdg, monkeypatch):
    read_fd, write_fd = os.pipe()
    monkeypatch.setenv("KEYSTEWARD_READY_FD", str(write_fd))
    monkeypatch.setenv("KEY_BROKER_READY_FD", "1")
    daemon._send_ready_on_fd()
    assert "KEYSTEWARD_READY_FD" not in os.environ
    os.set_blocking(read_fd, False)
    try:
        assert os.read(read_fd, 1) == b"."
    except BlockingIOError:
        pytest.fail("the daemon never signalled the new ready name")
    finally:
        os.close(read_fd)
        # The daemon closes the write end itself.
        with contextlib.suppress(OSError):
            os.close(write_fd)


@pytest.fixture(autouse=True)
def common_umask():
    """The trust walk refuses group-writable folders, so a run under a 002 umask
    must not make the folders these tests plant."""
    previous = os.umask(0o022)
    yield
    os.umask(previous)


def test_a_mapping_passed_to_the_resolver_supplies_its_own_home(tmp_path):
    home = tmp_path / "home"
    got = family.resolve({"HOME": str(home)}, "linux")
    assert got.config.value == str(home / ".config" / "keysteward" / "config.toml")
    assert got.state == str(home / ".local" / "state" / "keysteward")
    mac = family.resolve({"HOME": str(home)}, "darwin")
    assert mac.log.value == str(home / "Library" / "Logs" / "keysteward.log")
