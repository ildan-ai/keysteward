"""`launcher install`, `launcher check`, and what `start` and `status` say about the launcher."""

import os
import stat
import subprocess
import sys
from typing import List

import pytest

from keysteward import cli, harden, launcher_cmd
from keysteward import config as cfg
from keysteward.peer import launch as plaunch
from test_launcher_native import interpreter_choice, make_native

linux_only = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="the launcher is Linux only"
)


@pytest.fixture
def yama(tmp_path, monkeypatch):
    """The Yama level this test sees; the real one is read in the native tests."""

    def level(value: str) -> None:
        path = tmp_path / "ptrace_scope"
        path.write_text(f"{value}\n")
        monkeypatch.setattr(harden, "YAMA_PTRACE_SCOPE", str(path))

    level("2")
    return level


def output(capsys) -> str:
    captured = capsys.readouterr()
    return captured.out + captured.err


# -------- install --------


@linux_only
def test_install_links_the_interpreter_as_given_and_the_stable_name(
    short_dir, launcher_binary, yama, capsys
):
    folder = make_native(short_dir, launcher_binary)
    (folder / plaunch.INTERPRETER_LINK).unlink()
    home = short_dir / "home"
    code = launcher_cmd.install(
        python=interpreter_choice(), folder=str(folder), home=str(home)
    )
    said = output(capsys)
    assert code == 0, said
    link = folder / plaunch.INTERPRETER_LINK
    assert os.readlink(link) == os.path.abspath(interpreter_choice())
    stable = home / ".local" / "bin" / plaunch.LAUNCHER_FILE
    assert stable.resolve() == (folder / plaunch.LAUNCHER_FILE).resolve()
    assert f"#!{stable}" in said
    assert stat.S_IMODE((folder / plaunch.LAUNCHER_FILE).stat().st_mode) == 0o755


@linux_only
def test_install_replaces_its_own_stable_link_and_leaves_a_foreign_file_alone(
    short_dir, launcher_binary, yama, capsys
):
    folder = make_native(short_dir, launcher_binary)
    home = short_dir / "home"
    stable = home / ".local" / "bin" / plaunch.LAUNCHER_FILE
    assert launcher_cmd.install(str(interpreter_choice()), str(folder), str(home)) == 0
    assert launcher_cmd.install(str(interpreter_choice()), str(folder), str(home)) == 0
    stable.unlink()
    stable.write_text("not mine\n")
    capsys.readouterr()
    assert launcher_cmd.install(str(interpreter_choice()), str(folder), str(home)) == 1
    assert stable.read_text() == "not mine\n"
    assert "left alone" in output(capsys)


def test_install_without_a_launcher_says_which_wheel_to_install(
    short_dir, yama, capsys
):
    code = launcher_cmd.install(
        python=sys.executable, folder=str(short_dir / "absent"), home=str(short_dir)
    )
    assert code == 1 and "platform wheel" in output(capsys)


# -------- check (L13) --------


@linux_only
def test_check_passes_on_a_good_install_and_runs_the_whole_chain(
    short_dir, launcher_binary, yama, capsys
):
    folder = make_native(short_dir, launcher_binary)
    code = launcher_cmd.check(str(folder), str(short_dir / "home"))
    said = output(capsys)
    assert code == 0, said
    for step in ("yama", "launcher", "interpreter", "walk matched it"):
        assert step in said


@linux_only
def test_check_names_yama_when_the_level_is_1(short_dir, launcher_binary, yama, capsys):
    folder = make_native(short_dir, launcher_binary)
    yama("1")
    assert launcher_cmd.check(str(folder), str(short_dir)) == 1
    assert "FAIL yama" in output(capsys)


@linux_only
def test_check_names_the_group_writable_folder_and_the_umask_fix(
    short_dir, launcher_binary, yama, capsys
):
    folder = make_native(short_dir, launcher_binary)
    folder.chmod(0o775)
    assert launcher_cmd.check(str(folder), str(short_dir)) == 1
    said = output(capsys)
    assert "FAIL launcher folders" in said and "umask 022" in said


@linux_only
def test_check_names_a_launcher_that_does_not_match_its_digest(
    short_dir, launcher_binary, yama, capsys
):
    folder = make_native(short_dir, launcher_binary)
    (folder / plaunch.DIGEST_FILE).write_text("0" * 64 + "  ks-launch\n")
    assert launcher_cmd.check(str(folder), str(short_dir)) == 1
    assert "FAIL digest" in output(capsys)


@linux_only
def test_check_names_a_copy_where_the_stable_link_should_be(
    short_dir, launcher_binary, yama, capsys
):
    folder = make_native(short_dir, launcher_binary)
    home = short_dir / "home"
    (home / ".local" / "bin").mkdir(parents=True)
    copy = home / ".local" / "bin" / plaunch.LAUNCHER_FILE
    copy.write_bytes((folder / plaunch.LAUNCHER_FILE).read_bytes())
    copy.chmod(0o755)
    assert launcher_cmd.check(str(folder), str(home)) == 1
    assert "FAIL stable link" in output(capsys)


@linux_only
def test_check_names_a_missing_interpreter_link(
    short_dir, launcher_binary, yama, capsys
):
    folder = make_native(short_dir, launcher_binary)
    (folder / plaunch.INTERPRETER_LINK).unlink()
    assert launcher_cmd.check(str(folder), str(short_dir)) == 1
    assert "FAIL interpreter link" in output(capsys)


@linux_only
def test_check_names_a_launcher_that_cannot_be_executed(
    short_dir, launcher_binary, yama, capsys, monkeypatch
):
    folder = make_native(short_dir, launcher_binary)

    def refuse_exec(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(subprocess, "Popen", refuse_exec)
    assert launcher_cmd.check(str(folder), str(short_dir)) == 1
    assert "FAIL execve of the launcher" in output(capsys)


@linux_only
def test_check_names_the_walk_when_a_namespace_differs(
    short_dir, launcher_binary, yama, capsys, monkeypatch
):
    folder = make_native(short_dir, launcher_binary)
    real = plaunch.own_namespaces
    monkeypatch.setattr(plaunch, "own_namespaces", lambda *a: ("user:[1]", real()[1]))
    assert launcher_cmd.check(str(folder), str(short_dir)) == 1
    assert "why=namespace" in output(capsys)


# -------- start and status (L15, L16) --------


@linux_only
def test_start_lines_name_the_launcher_digest_and_each_entrys_first_line(
    short_dir, launcher_binary
):
    folder = make_native(short_dir, launcher_binary)
    launcher = folder / plaunch.LAUNCHER_FILE
    good = short_dir / "good"
    good.write_text(f"#!{launcher}\nprint()\n")
    other = short_dir / "other"
    other.write_text("#!/usr/bin/env python3\nprint()\n")
    native = short_dir / "native-tool"
    native.write_bytes(b"\x7fELF" + bytes(16))
    lines = launcher_cmd.start_lines(
        {"good": str(good), "other": str(other), "native": str(native)}, str(folder)
    )
    digest = plaunch.sha256_of(str(launcher))
    assert lines[0] == f"launcher: {launcher} sha256 {digest}"
    assert "  good: first line names the launcher" in lines
    assert "  other: first line does not name the launcher" in lines
    assert (
        "  native: native executable, counted only when started through the launcher"
        in lines
    )


def test_start_lines_without_a_launcher_say_the_broker_will_serve_nobody(short_dir):
    lines = launcher_cmd.start_lines({}, str(short_dir / "absent"))
    assert (
        len(lines) == 1 and "serve nobody" in lines[0] and "platform wheel" in lines[0]
    )


def test_start_prints_the_launcher_before_the_limits_and_before_the_launch(
    short_dir, monkeypatch
):
    from test_broker import write_config
    from test_read_limits import start_in_process

    config = write_config(short_dir)
    events = start_in_process(monkeypatch, short_dir, config)
    monkeypatch.setattr(cfg, "PLATFORM", "linux")
    monkeypatch.setattr(
        launcher_cmd, "start_lines", lambda sanctioned, folder=None: ["launcher: x"]
    )
    assert cli.start() == 0
    texts: List[str] = [e[1] for e in events if len(e) > 1]
    assert texts.index("launcher: x") < next(
        i for i, t in enumerate(texts) if t.startswith("limits:")
    )
    assert ("launch",) in events


def test_start_prints_no_launcher_line_off_linux(short_dir, monkeypatch):
    from test_broker import write_config
    from test_read_limits import start_in_process

    config = write_config(short_dir)
    events = start_in_process(monkeypatch, short_dir, config)
    monkeypatch.setattr(cfg, "PLATFORM", "darwin")
    monkeypatch.setattr(
        launcher_cmd, "start_lines", lambda sanctioned, folder=None: ["launcher: x"]
    )
    assert cli.start() == 0
    assert all("launcher" not in e[1] for e in events if len(e) > 1)


def test_the_start_lines_hold_no_key_value(short_dir):
    sentinel = "SENTINEL-VALUE-DO-NOT-PRINT"
    tool = short_dir / "tool"
    tool.write_text(f"#!/bin/sh\n# {sentinel}\n")
    lines = launcher_cmd.start_lines({"tool": str(tool)}, str(short_dir / "absent"))
    assert sentinel not in "\n".join(lines)


def test_status_shows_the_launcher_the_level_and_why_the_layer_is_none(short_dir, yama):
    line = launcher_cmd.status_line(str(short_dir / "absent"))
    assert "launcher: none" in line and "ptrace_scope 2" in line
    assert "Linux layer: none" in line


@linux_only
def test_status_shows_a_serving_layer_when_the_launcher_is_good(
    short_dir, launcher_binary, yama
):
    folder = make_native(short_dir, launcher_binary)
    line = launcher_cmd.status_line(str(folder))
    assert (
        "Linux layer: serving" in line
        and plaunch.sha256_of(str(folder / plaunch.LAUNCHER_FILE)) in line
    )


def test_the_launcher_verb_is_unknown_off_linux(monkeypatch, capsys):
    monkeypatch.setattr(cfg, "PLATFORM", "darwin")
    assert cli.main(["launcher", "check"]) == 2
    assert "usage" in capsys.readouterr().err


def test_the_launcher_verb_reaches_the_commands_on_linux(monkeypatch):
    seen: List[List[str]] = []
    monkeypatch.setattr(cfg, "PLATFORM", "linux")
    monkeypatch.setattr(launcher_cmd, "run", lambda args: seen.append(args) or 0)
    assert cli.main(["launcher", "check"]) == 0
    assert seen == [["check"]]


@linux_only
def test_a_shebang_with_an_argument_after_the_launcher_is_not_called_good(
    short_dir, launcher_binary
):
    folder = make_native(short_dir, launcher_binary)
    launcher = folder / plaunch.LAUNCHER_FILE
    tool = short_dir / "with-arg"
    tool.write_text(f"#!{launcher} -x\nprint()\n")
    lines = launcher_cmd.start_lines({"tool": str(tool)}, str(folder))
    assert (
        "  tool: first line has an argument after the launcher, which it does not take"
        in lines
    )
