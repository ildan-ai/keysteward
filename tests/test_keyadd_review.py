"""Faults the review of the add command found, each written to fail on the code that had it."""

from __future__ import annotations

import struct
import subprocess
import sys

import pytest

from keyadd_support import BASE, PROXY_ARGS, Calls, plant
from test_operator_check import homes  # noqa: F401


@pytest.fixture
def where(homes):  # noqa: F811
    """(root, config home, state home) of clean XDG homes."""
    return homes


def test_the_windows_line_is_reached_where_the_posix_lock_module_does_not_exist():
    code = (
        "import sys\n"
        "sys.modules['fcntl'] = None\n"
        "from keysteward import config as cfg\n"
        "cfg.PLATFORM = 'win32'\n"
        "from keysteward import keyadd\n"
        "sys.exit(keyadd.run(['X', '--for', 'p', '--hand-out']))\n"
    )
    done = subprocess.run(
        [sys.executable, "-I", "-c", code], capture_output=True, text=True, check=False
    )
    assert done.returncode == 15, done.stderr
    assert "add is not available on Windows yet" in done.stderr


def test_the_lock_is_held_before_the_config_is_read(where, monkeypatch):
    from keysteward import keyadd

    plant(where[1])
    order = []
    real_lock, real_read = keyadd._take_lock, keyadd._read_trusted
    monkeypatch.setattr(
        keyadd, "_take_lock", lambda real: order.append("lock") or real_lock(real)
    )
    monkeypatch.setattr(
        keyadd, "_read_trusted", lambda path: order.append("read") or real_read(path)
    )
    assert keyadd.run(PROXY_ARGS, Calls().deps()) == 0
    assert order[0] == "lock"
    assert "read" in order


def test_a_path_that_moved_between_the_lock_and_the_read_is_refused(
    where, monkeypatch, capsys
):
    from keysteward import keyadd

    path = plant(where[1])
    before = path.read_text()
    real_read = keyadd._read_trusted
    monkeypatch.setattr(
        keyadd,
        "_read_trusted",
        lambda p: (str(path.parent / "elsewhere.toml"), real_read(p)[1]),
    )
    assert keyadd.run(PROXY_ARGS, Calls().deps()) == 1
    assert "path changed" in capsys.readouterr().err
    assert path.read_text() == before


@pytest.mark.parametrize(
    "flags, locked", [(0x10, True), (0, False), (0x10 | 0x8, True)]
)
def test_the_linux_immutable_attribute_is_found_before_anything_changes(
    where, monkeypatch, capsys, flags, locked
):
    import fcntl

    from keysteward import keyadd

    path = plant(where[1])
    seen = []

    def ioctl(fd, request, buf):
        seen.append(request)
        return struct.pack("l", flags)

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(fcntl, "ioctl", ioctl)
    problem = keyadd._write_problem(str(path))
    assert (problem is not None and "immutable flag" in problem) is locked
    if struct.calcsize("l") == 8:
        assert seen == [0x80086601]


def test_a_file_system_that_cannot_report_attributes_is_not_called_locked(
    where, monkeypatch
):
    import fcntl

    from keysteward import keyadd

    path = plant(where[1])

    def ioctl(fd, request, buf):
        raise OSError(25, "Inappropriate ioctl for device")

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(fcntl, "ioctl", ioctl)
    assert keyadd._write_problem(str(path)) is None


@pytest.mark.parametrize(
    "port", ["\u00b2", "\u0663\u0663", "-1", "65536", "0", "", "9" * 5000, "00443x"]
)
def test_a_port_that_is_not_a_plain_number_is_a_usage_error(where, capsys, port):
    from keysteward import keyadd

    plant(where[1])
    code = keyadd.run([*PROXY_ARGS, "--port", port], Calls().deps())
    assert code == 2
    assert capsys.readouterr().err.startswith("usage: keysteward add")


def test_line_endings_that_are_not_all_the_same_are_refused():
    from keysteward import keyadd, tomledit

    text = BASE.replace("{cli}", "/x").replace("{batch}", "/y")
    mixed = text.replace("\n", "\r\n") + "\n"
    request = keyadd.Request("P2", ("cli",), False, "api2.example.com", "X-Api-Key")
    with pytest.raises(tomledit.ShapeRefused):
        keyadd.edit_text(mixed, request)
    lone = text.replace("\n", "\r\n", 3)
    with pytest.raises(tomledit.ShapeRefused):
        keyadd.edit_text(lone, request)


def test_a_renumbering_that_fails_after_the_restore_says_so_and_undo_still_works(
    where, monkeypatch, capsys
):
    import os

    from keysteward import keyadd

    path = plant(where[1])
    start = path.read_text()
    for name in ("A1", "A2", "A3"):
        assert keyadd.run([name, "--for", "batch", "--hand-out"], Calls().deps()) == 0
    after_two = (path.parent / "config.toml.previous.1").read_text()
    real_replace = os.replace

    def replace(source, target, *args, **kwargs):
        if str(target).endswith(".previous.1"):
            raise OSError(5, "Input/output error")
        return real_replace(source, target, *args, **kwargs)

    monkeypatch.setattr(os, "replace", replace)
    assert keyadd.run(["--undo"], Calls().deps()) == 1
    err = capsys.readouterr().err
    assert "the copies could not be renumbered" in err
    assert path.read_text() == after_two
    monkeypatch.setattr(os, "replace", real_replace)
    # the gap is tolerated: the next undo takes the newest copy that is left
    assert keyadd.run(["--undo"], Calls().deps()) == 0
    assert path.read_text() != after_two
    assert start


def test_a_lock_file_that_cannot_be_opened_is_a_clear_refusal(where, capsys):
    from keysteward import keyadd

    path = plant(where[1])
    before = path.read_text()
    (path.parent / "config.toml.lock").symlink_to(path.parent / "elsewhere")
    assert keyadd.run(PROXY_ARGS, Calls().deps()) == 1
    assert "cannot open the lock file" in capsys.readouterr().err
    assert path.read_text() == before


def test_an_undo_that_cannot_remove_the_restored_copy_does_not_report_success(
    where, monkeypatch, capsys
):
    import os

    from keysteward import keyadd

    path = plant(where[1])
    assert keyadd.run(PROXY_ARGS, Calls().deps()) == 0
    real_unlink = os.unlink

    def unlink(target, *args, **kwargs):
        if str(target).endswith(".previous.1"):
            raise OSError(13, "Permission denied")
        return real_unlink(target, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", unlink)
    assert keyadd.run(["--undo"], Calls().deps()) == 1
    assert "could not be removed" in capsys.readouterr().err
    assert "P2" not in path.read_text()


def test_an_undo_that_cannot_remove_an_identical_copy_changes_nothing(
    where, monkeypatch, capsys
):
    import os

    from keysteward import keyadd

    path = plant(where[1])
    assert keyadd.run(PROXY_ARGS, Calls().deps()) == 0
    changed = path.read_text()
    copy = path.parent / "config.toml.previous.2"
    copy.write_text(changed)
    os.chmod(copy, 0o600)
    real_unlink = os.unlink

    def unlink(target, *args, **kwargs):
        if str(target).endswith(".previous.2"):
            raise OSError(13, "Permission denied")
        return real_unlink(target, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", unlink)
    assert keyadd.run(["--undo"], Calls().deps()) == 1
    assert "could not be removed" in capsys.readouterr().err
    assert path.read_text() == changed
