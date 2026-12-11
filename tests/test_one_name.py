"""3.0.0 carries one name: what the old names do now, and what they never do.

Each test here fails on a build that still reads the old family, the old
variables or the old rehearsal selector.
"""

import builtins
import io
import os

import pytest

from keysteward import cli, client, family
from old_names import (
    OLD_FOLDER,
    OLD_LOG_LEAF,
    OLD_PATH_VARIABLES,
    OLD_REHEARSAL_VARIABLE,
    OLD_SOCKET_LEAF,
)
from test_paths import (  # noqa: F401
    NEW,
    Stopped,
    common_umask,
    defaults,
    plant,
    refuse_launch,
    run_check,
)

OLD_ONLY_LINE = (
    "keysteward: no config at {path}; a config left under the previous product "
    "name is not read. Copy it to that path; see the CHANGELOG entry for 3.0.0"
)
OLD_ONLY_NOTE = (
    "a config under the previous product name exists and is not read; "
    "see the CHANGELOG entry for 3.0.0"
)
REHEARSAL_LINE = (
    "keysteward: a rehearsal variable under the previous product name is set; "
    "unset it, or use KEYSTEWARD_STAND_IN_VALUE"
)


SPIED_OS_CALLS = ("open", "stat", "lstat", "scandir", "listdir", "access", "readlink")


class Spy:
    """Every filesystem call on a path under an old name, once the test arms it.

    It covers the ways Python reads a file or a folder: `open` (also through
    `pathlib`, which goes by `io.open`), `os.open`, `os.stat`, `os.lstat`,
    `os.scandir`, `os.listdir`, `os.access` and `os.readlink`. A test plants its
    files first, then arms the spy.
    """

    def __init__(self):
        self.armed = False
        self.calls = []

    def arm(self):
        self.armed = True

    def note(self, kind, path):
        if self.armed and OLD_FOLDER in str(path):
            self.calls.append((kind, str(path)))

    def beyond(self, allowed):
        """The calls that are not the one allowed lstat of the old default config."""
        return [c for c in self.calls if c != ("os.lstat", str(allowed))]


@pytest.fixture
def opens(monkeypatch):
    spy = Spy()

    def wrap(owner, name, kind):
        real = getattr(owner, name)

        def spied(path, *args, **kwargs):
            spy.note(kind, path)
            return real(path, *args, **kwargs)

        monkeypatch.setattr(owner, name, spied)

    wrap(builtins, "open", "builtins.open")
    wrap(io, "open", "io.open")
    for name in SPIED_OS_CALLS:
        wrap(os, name, f"os.{name}")
    return spy


def plant_old(config_home, state_home, readable=True, spy=None):
    """An old-family config, state folder, socket and log, each a trap."""
    old = plant(config_home, OLD_FOLDER)
    old_state = state_home / OLD_FOLDER
    (old_state / "run").mkdir(parents=True)
    (old_state / "run" / OLD_SOCKET_LEAF).write_text("")
    (old_state / OLD_LOG_LEAF).write_text("")
    (old_state / "pid").write_text("999999999\nstarted\ncommand\n")
    if not readable:
        old.chmod(0)
    if spy is not None:
        spy.arm()
    return old


def old_files(config_home, state_home):
    return sorted(str(p) for root in (config_home, state_home) for p in root.rglob("*"))


def old_default_config(config_home):
    return config_home / OLD_FOLDER / "config.toml"


# ------------------------- the variables are not read ----------------------


@pytest.mark.parametrize("name", OLD_PATH_VARIABLES)
def test_an_old_path_variable_alone_is_ignored_without_a_word(
    xdg, monkeypatch, capsys, tmp_path, name
):
    monkeypatch.setenv(name, str(tmp_path / "planted"))
    res = family.resolve()
    for label in ("config", "socket", "status", "log"):
        choice = getattr(res, label)
        assert choice.name is None and choice.origin == "default"
        assert str(tmp_path / "planted") not in choice.value
    assert res.socket.value == defaults(xdg[1])["socket"]
    assert capsys.readouterr() == ("", "")


def test_the_client_does_not_connect_to_an_old_socket_variable(
    xdg, monkeypatch, tmp_path
):
    monkeypatch.setenv(OLD_PATH_VARIABLES[0], str(tmp_path / "old.sock"))
    assert client.socket_path() == defaults(xdg[1])["socket"]


def test_with_both_names_set_the_new_one_is_used_and_no_note_is_printed(
    xdg, monkeypatch, capsys, tmp_path
):
    plant(xdg[0])
    mine = tmp_path / "mine"
    mine.mkdir(mode=0o700)
    monkeypatch.setenv("KEYSTEWARD_SOCKET", str(mine / "s"))
    monkeypatch.setenv(OLD_PATH_VARIABLES[0], str(tmp_path / "old.sock"))
    _, out, err = run_check(capsys)
    assert f"socket: {mine / 's'} (set by KEYSTEWARD_SOCKET)" in out
    assert "note:" not in out + err


# ------------------------------ one set of files ---------------------------


def test_the_old_family_is_never_the_default(xdg):
    config_home, state_home = xdg
    plant_old(config_home, state_home)
    res = family.resolve()
    assert res.config.value == str(config_home / NEW["folder"] / "config.toml")
    assert res.state == str(state_home / NEW["folder"])
    assert res.log.value.endswith(NEW["log"])
    assert res.socket.value.endswith(NEW["socket"])


def test_check_prints_a_paths_header_and_no_family_line(xdg, monkeypatch, capsys):
    plant(xdg[0])
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    code, out, _ = run_check(capsys)
    lines = out.splitlines()
    assert code == 0
    assert "paths:" in lines
    assert not [ln for ln in lines if ln.startswith("family:")]
    for label in ("config", "state", "socket", "log", "status", "pid"):
        assert any(ln.startswith(f"  {label}: ") for ln in lines), label


def test_status_prints_a_paths_header_and_no_family_line(xdg, capsys):
    cli.status()
    lines = capsys.readouterr().out.splitlines()
    assert "paths:" in lines
    assert not [ln for ln in lines if ln.startswith("family:")]


# ------------------------- the old config alone fails closed ---------------


@pytest.mark.parametrize("readable", [True, False], ids=["readable", "unreadable"])
def test_start_with_only_the_old_config_fails_closed(
    xdg, monkeypatch, capsys, opens, readable
):
    config_home, state_home = xdg
    old = plant_old(config_home, state_home, readable, spy=opens)
    before = old_files(config_home, state_home)
    opens.calls.clear()
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    monkeypatch.setattr(cli, "_launch", lambda paths: refuse_launch())
    assert cli.start() == 1
    out, err = capsys.readouterr()
    new_path = config_home / NEW["folder"] / "config.toml"
    assert err == OLD_ONLY_LINE.format(path=new_path) + "\n"
    assert out == ""
    # One lstat of the old default config, and nothing else under the old names.
    assert opens.calls == [("os.lstat", str(old_default_config(config_home)))]
    assert old_files(config_home, state_home) == before
    assert not (config_home / NEW["folder"]).exists()
    assert not (state_home / NEW["folder"]).exists()
    old.chmod(0o600)


@pytest.mark.parametrize("readable", [True, False], ids=["readable", "unreadable"])
def test_check_with_only_the_old_config_fails_closed(xdg, capsys, opens, readable):
    config_home, state_home = xdg
    old = plant_old(config_home, state_home, readable, spy=opens)
    code, _, err = run_check(capsys)
    new_path = config_home / NEW["folder"] / "config.toml"
    assert code == 1
    assert err.splitlines()[-1] == OLD_ONLY_LINE.format(path=new_path)
    assert opens.calls == [("os.lstat", str(old_default_config(config_home)))]
    old.chmod(0o600)


def test_with_neither_config_the_line_is_the_plain_refusal(xdg, monkeypatch, capsys):
    config_home, _ = xdg
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    monkeypatch.setattr(cli, "_launch", lambda paths: refuse_launch())
    assert cli.start() == 1
    new_path = config_home / NEW["folder"] / "config.toml"
    assert capsys.readouterr().err == f"keysteward: no config file at {new_path}\n"


def test_with_both_configs_the_new_one_is_used_and_the_old_never_opened(
    xdg, monkeypatch, capsys, opens
):
    config_home, state_home = xdg
    plant_old(config_home, state_home, spy=opens)
    plant(config_home)
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    handed = {}

    def launch(paths):
        handed.update(paths)
        raise Stopped

    monkeypatch.setattr(cli, "_launch", launch)
    with pytest.raises(Stopped):
        cli.start()
    assert handed["state"] == str(state_home / NEW["folder"])
    assert opens.calls == []


def test_status_and_stop_note_the_old_config_only_when_it_is_the_only_one(
    xdg, monkeypatch, capsys, opens
):
    config_home, state_home = xdg
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)

    def notes():
        cli.status()
        cli.stop()
        out, err = capsys.readouterr()
        return [ln for ln in (out + err).splitlines() if ln == OLD_ONLY_NOTE]

    assert notes() == []  # neither
    plant_old(config_home, state_home, spy=opens)
    assert notes() == [OLD_ONLY_NOTE, OLD_ONLY_NOTE]  # the old one alone
    plant(config_home)
    assert notes() == []  # both
    assert opens.beyond(old_default_config(config_home)) == []


def test_the_client_with_no_config_does_not_look_for_the_old_one(
    xdg, monkeypatch, capsys, opens
):
    config_home, state_home = xdg
    plant_old(config_home, state_home, spy=opens)
    with pytest.raises(Exception):
        client.fetch("ALPHA_API_KEY")
    assert opens.calls == []


# ---------------------------- the rehearsal selector -----------------------


@pytest.mark.parametrize("value", ["rehearsal", ""], ids=["set", "empty"])
def test_start_refuses_an_old_rehearsal_variable_before_any_launch(
    xdg, monkeypatch, capsys, value
):
    plant(xdg[0])
    monkeypatch.setenv(OLD_REHEARSAL_VARIABLE, value)
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    monkeypatch.setattr(cli, "_launch", lambda paths: refuse_launch())
    assert cli.start() == 1
    assert capsys.readouterr().err.splitlines()[-1] == REHEARSAL_LINE


@pytest.mark.parametrize("value", ["rehearsal", ""], ids=["set", "empty"])
def test_check_refuses_an_old_rehearsal_variable(xdg, monkeypatch, capsys, value):
    plant(xdg[0])
    monkeypatch.setenv(OLD_REHEARSAL_VARIABLE, value)
    code, out, err = run_check(capsys)
    assert code == 1
    assert err == REHEARSAL_LINE + "\n"
    assert out == ""


def test_the_rehearsal_line_names_no_old_variable():
    assert OLD_REHEARSAL_VARIABLE not in REHEARSAL_LINE
    assert OLD_FOLDER not in REHEARSAL_LINE


def test_the_spy_sees_each_way_of_reading_an_old_file(xdg, opens):
    # Positive control: a read the spy missed would let an empty result pass.
    config_home, state_home = xdg
    old = plant_old(config_home, state_home, spy=opens)
    old.read_text()  # pathlib goes by io.open
    open(old).close()
    os.close(os.open(old, os.O_RDONLY))
    os.stat(old)
    os.lstat(old)
    os.access(old, os.R_OK)
    with os.scandir(old.parent):
        pass
    os.listdir(old.parent)
    with pytest.raises(OSError):
        os.readlink(old)  # not a link: the call is still seen
    kinds = {kind for kind, _ in opens.calls}
    expected = {"builtins.open", "io.open"} | {f"os.{n}" for n in SPIED_OS_CALLS}
    assert kinds == expected
