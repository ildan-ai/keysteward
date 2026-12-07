"""The backend program's environment, the heartbeat's temp file and the log's mode."""

import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

from keysteward import audit, cli
from keysteward.rotating_log import RotatingLog
from keysteward.runners import base as rbase
from keysteward.runners import darwin as rdarwin
from keysteward.runners import linux as rlinux
from test_broker import allow_op, fake_op, mac_only

# Names a hostile shell can export to steer or load code into the child: a loader
# variable, a service-account token, a session, a proxy, a certificate bundle.
HOSTILE = {
    "LD_PRELOAD": "/nonexistent/preload.so",
    "LD_LIBRARY_PATH": "/nonexistent",
    "OP_SERVICE_ACCOUNT_TOKEN": "not-a-real-token",
    "OP_SESSION_example": "not-a-real-session",
    "OP_CONNECT_HOST": "http://127.0.0.1:1",
    "OP_CONFIG_DIR": "/nonexistent/config",
    "HTTPS_PROXY": "http://127.0.0.1:1",
    "SSL_CERT_FILE": "/nonexistent/ca.pem",
    "KS_SENTINEL": "leaked-into-op",
}

DUMP_ENV = "import json, os\nprint(json.dumps(dict(os.environ)))\n"


def plant(monkeypatch, extra=None):
    for name, value in {**HOSTILE, **(extra or {})}.items():
        monkeypatch.setenv(name, value)


def test_the_backend_environment_is_the_named_variables_and_a_fixed_path():
    given = {**HOSTILE, "HOME": "/h", "USER": "u", "PATH": "/evil/bin", "X": "y"}
    assert rbase.backend_environment(given) == {
        "HOME": "/h",
        "USER": "u",
        "PATH": rbase.POSIX_SAFE_PATH,
    }


def test_the_backend_environment_keeps_the_account_choice_and_the_unlock_setting():
    # Without OP_ACCOUNT, `op` signed in to more than one account cannot pick
    # one and exits 1 before any prompt.
    given = {**HOSTILE, "OP_ACCOUNT": "acct", "OP_BIOMETRIC_UNLOCK_ENABLED": "true"}
    kept = rbase.backend_environment(given)
    assert kept["OP_ACCOUNT"] == "acct"
    assert kept["OP_BIOMETRIC_UNLOCK_ENABLED"] == "true"
    assert not set(HOSTILE) & set(kept)


def test_a_backend_environment_without_the_named_variables_still_has_a_path():
    assert rbase.backend_environment({}) == {"PATH": rbase.POSIX_SAFE_PATH}


def test_linux_op_gets_no_variable_outside_the_list(short_dir, monkeypatch):
    plant(monkeypatch, {"HOME": "/home/stand-in", "XDG_RUNTIME_DIR": "/run/user/1"})
    op = fake_op(short_dir, DUMP_ENV)
    result = rlinux.LinuxOpRunner(str(op), trust=allow_op).run(["inject"], b"", 20)
    assert result.returncode == 0
    seen = json.loads(result.stdout)
    assert not set(HOSTILE) & set(seen)
    assert seen["HOME"] == "/home/stand-in"
    assert seen["XDG_RUNTIME_DIR"] == "/run/user/1"
    assert seen["PATH"] == rbase.POSIX_SAFE_PATH
    # Only listed names, plus whatever the interpreter itself adds on start.
    allowed = set(rbase.POSIX_ENV_KEEP) | {
        "PATH",
        "LC_CTYPE",
        "__CF_USER_TEXT_ENCODING",
    }
    assert set(seen) <= allowed


class StandInSpawner(rdarwin.DarwinOpSpawner):
    """The real posix_spawn path, with the code check answered yes."""

    def code_matches(self, pid):
        return True


@mac_only
def test_macos_op_gets_no_variable_outside_the_list(monkeypatch):
    plant(monkeypatch, {"HOME": "/Users/stand-in"})
    result = rdarwin.OpChecker(StandInSpawner(), "/usr/bin/env").run([], b"", 20)
    assert result.returncode == 0
    seen = dict(line.split("=", 1) for line in result.stdout.decode().splitlines())
    assert not set(HOSTILE) & set(seen)
    assert seen["HOME"] == "/Users/stand-in"
    assert seen["PATH"] == rbase.POSIX_SAFE_PATH


# ----------------------------- the heartbeat -----------------------------


def beat(status: Path) -> None:
    audit.beat_writer(str(status), lambda: 1.0, lambda: ["a"], lambda: 2.0)()


def test_the_heartbeat_does_not_write_through_a_planted_link(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("PRECIOUS")
    status = tmp_path / "status"
    os.symlink(victim, f"{status}.tmp")
    beat(status)
    assert victim.read_text() == "PRECIOUS"
    # The beat still lands, as a regular owner-only file.
    assert json.loads(status.read_text())["services"] == ["a"]
    assert not status.is_symlink()
    assert stat.S_IMODE(status.stat().st_mode) == 0o600


def test_the_heartbeat_does_not_write_through_a_dangling_link(tmp_path):
    target = tmp_path / "not-yet"
    status = tmp_path / "status"
    os.symlink(target, f"{status}.tmp")
    beat(status)
    assert not target.exists()
    assert json.loads(status.read_text())["services"] == ["a"]


def test_a_link_that_wins_the_race_refuses_the_beat(tmp_path, monkeypatch):
    victim = tmp_path / "victim.txt"
    victim.write_text("PRECIOUS")
    status = tmp_path / "status"
    real_unlink = os.unlink

    def unlink_then_plant(path, *args, **kwargs):
        if os.path.lexists(path):
            real_unlink(path, *args, **kwargs)
        os.symlink(victim, path)

    monkeypatch.setattr(audit.os, "unlink", unlink_then_plant)
    beat(status)
    assert victim.read_text() == "PRECIOUS"
    assert not status.exists()


# ------------------------------- the log mode -------------------------------


@pytest.fixture
def umask_022():
    previous = os.umask(0o022)
    yield
    os.umask(previous)


def mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def test_a_new_log_is_owner_only_under_a_common_umask(tmp_path, umask_022):
    path = tmp_path / "broker.log"
    log = RotatingLog(str(path))
    log("hello")
    log.close()
    assert mode(path) == 0o600


def test_a_rotated_log_and_its_replacement_stay_owner_only(tmp_path, umask_022):
    path = tmp_path / "broker.log"
    log = RotatingLog(str(path), max_bytes=100)
    for n in range(20):
        log(f"line {n:04d} " + "x" * 30)
    log.close()
    files = sorted(tmp_path.iterdir())
    assert len(files) > 2
    assert {mode(p) for p in files} == {0o600}


def test_a_log_an_older_version_made_world_readable_loses_access_for_others(
    tmp_path, umask_022
):
    path = tmp_path / "broker.log"
    path.write_text("old\n")
    os.chmod(path, 0o644)
    log = RotatingLog(str(path))
    log("new")
    log.close()
    assert mode(path) == 0o640
    assert path.read_text() == "old\nnew\n"


def test_a_group_readable_log_keeps_its_group_access(tmp_path, umask_022):
    path = tmp_path / "broker.log"
    path.write_text("")
    os.chmod(path, 0o640)
    log = RotatingLog(str(path))
    log("x")
    log.close()
    assert mode(path) == 0o640


def test_the_daemon_is_not_given_loader_variables():
    given = {
        "LD_PRELOAD": "/x.so",
        "LD_AUDIT": "/x.so",
        "DYLD_INSERT_LIBRARIES": "/x.dylib",
        "HOME": "/h",
    }
    env = cli.daemon_environment(given, "9")
    assert set(env) == {"HOME", "KEY_BROKER_READY_FD"}


@pytest.mark.parametrize("name", ["GCONV_PATH", "LOCPATH", "NLSPATH"])
def test_the_daemon_is_not_given_a_variable_that_names_libc_modules(name):
    env = cli.daemon_environment({name: "/x", "HOME": "/h"}, "9")
    assert name not in env
    assert env["HOME"] == "/h"
    assert env["KEY_BROKER_READY_FD"] == "9"


def test_the_daemon_and_the_peer_check_share_one_libc_module_list():
    from keysteward.peer import base as pbase

    assert cli.LIBC_MODULE_NAMES is pbase.LIBC_MODULE_NAMES
    assert cli.LIBC_MODULE_NAMES == {"GCONV_PATH", "LOCPATH", "NLSPATH"}
    assert pbase.INJECTION_ENV >= cli.LIBC_MODULE_NAMES


def test_the_start_path_creates_the_log_owner_only(tmp_path, umask_022, monkeypatch):
    log = tmp_path / "broker.log"
    seen = []
    real = subprocess.Popen

    def popen(argv, **options):
        if argv[-2:] == ["-m", cli.DAEMON_MODULE]:
            seen.append(options["stdout"])
            return real(["true"])
        return real(argv, **options)

    monkeypatch.setattr(cli.subprocess, "Popen", popen)
    monkeypatch.setattr(cli, "_await_broker", lambda *args: 0)
    assert cli._launch({"log": str(log)}) == 0
    assert mode(log) == 0o600
    assert seen
