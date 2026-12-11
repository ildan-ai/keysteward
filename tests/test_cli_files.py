"""The files the commands write and read: planted links and non-finite times."""

import os
import stat

import pytest

from keysteward import cli


def test_the_pid_file_write_does_not_follow_a_planted_link(short_dir):
    victim = short_dir / "victim"
    victim.write_text("keep me")
    pidfile = short_dir / "pid"
    (short_dir / "pid.tmp").symlink_to(victim)
    cli.write_pidfile(str(pidfile), os.getpid())
    assert victim.read_text() == "keep me"
    assert pidfile.read_text().splitlines()[0] == str(os.getpid())
    assert not (short_dir / "pid.tmp").exists()


@pytest.mark.parametrize("bad", ["NaN", "Infinity", "-Infinity"])
def test_a_status_file_with_a_non_finite_time_is_stale_not_a_crash(
    short_dir, monkeypatch, capsys, bad
):
    status = short_dir / "status"
    status.write_text(f'{{"beat": {bad}, "cap_at": 9999999999, "services": ["A"]}}')
    monkeypatch.setenv("KEYSTEWARD_STATUS", str(status))
    assert cli.status() == 1
    assert "stale: the status file is unreadable" in capsys.readouterr().out


@pytest.mark.parametrize("mode", [0o775, 0o770, 0o707, 0o777])
def test_an_owned_state_folder_with_wider_bits_is_set_to_private(short_dir, mode):
    # Checked directly so no start command runs, which would launch a real
    # broker. An owned folder with group or other bits is made private rather
    # than refused; only a foreign owner is refused.
    folder = short_dir / "state" / "keysteward"
    folder.mkdir(parents=True)
    folder.chmod(mode)
    reason = cli.state_dir_problem(str(folder))
    assert reason is None
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700


def test_a_foreign_owned_state_folder_is_still_refused(short_dir, monkeypatch):
    # A folder owned by someone else is refused, not chmodded: the owner is the
    # case we cannot fix.
    folder = short_dir / "state" / "keysteward"
    folder.mkdir(parents=True)
    folder.chmod(0o755)
    foreign_uid = os.stat(folder).st_uid + 1
    monkeypatch.setattr(cli.os, "getuid", lambda: foreign_uid)
    reason = cli.state_dir_problem(str(folder))
    assert reason is not None
    assert "must be owned by this user" in reason
    assert stat.S_IMODE(folder.stat().st_mode) == 0o755


def test_start_accepts_an_existing_private_state_folder(short_dir):
    assert cli.state_dir_problem(str(short_dir)) is None
