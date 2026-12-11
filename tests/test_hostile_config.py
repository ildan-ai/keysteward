"""A config file the reader cannot use is a refusal with its reason, never a traceback.

The broker refuses to start. The client refuses too, and never falls back to the
default socket: a config that exists but cannot be read is not a reason to try
another socket.
"""

import os
import subprocess
from pathlib import Path

import pytest

from keysteward import config as cfg
from keysteward import daemon
from keysteward import errors as kerrors
from old_names import OLD_VARIABLE_PREFIX
from test_broker import CLIENT_ARGV, SENTINEL, AllowAll, write_config_text
from transport import socket_transport_only


def nested(short_dir: Path) -> Path:
    return write_config_text(short_dir, "a = " + "[" * 1000 + "]" * 1000)


def oversize(short_dir: Path) -> Path:
    return write_config_text(short_dir, "# " + "x" * cfg.MAX_CONFIG_BYTES + "\n")


def not_utf8(short_dir: Path) -> Path:
    path = write_config_text(short_dir, "")
    path.write_bytes(b'services = ["\xff\xfe"]\n')
    return path


def not_toml(short_dir: Path) -> Path:
    return write_config_text(short_dir, "this = = is not toml\n")


def unreadable(short_dir: Path) -> Path:
    path = write_config_text(short_dir, 'services = ["A"]\n')
    path.chmod(0)
    return path


def a_folder(short_dir: Path) -> Path:
    path = short_dir / "config.toml"
    path.mkdir()
    path.chmod(0o700)
    return path


HOSTILE = [
    (nested, "nested too deeply"),
    (oversize, "larger than"),
    (not_utf8, "not UTF-8"),
    (not_toml, "not valid TOML"),
    (unreadable, "cannot read config"),
    (a_folder, "cannot read config"),
]
IDS = ["nested", "oversize", "not-utf8", "not-toml", "unreadable", "folder"]


@pytest.fixture(autouse=True)
def plain_terminal(monkeypatch):
    monkeypatch.delenv("CLAUDECODE", raising=False)
    monkeypatch.delenv("OPENCODE", raising=False)
    monkeypatch.delenv("KEYSTEWARD_STAND_IN_VALUE", raising=False)


@pytest.mark.skipif(os.getuid() == 0, reason="root can read a mode 0 file")
@pytest.mark.parametrize(("make", "reason"), HOSTILE, ids=IDS)
def test_the_broker_config_load_names_the_reason(short_dir, make, reason):
    path = make(short_dir)
    with pytest.raises(kerrors.BrokerError, match=reason):
        cfg.load_config(str(path))


@pytest.mark.skipif(os.getuid() == 0, reason="root can read a mode 0 file")
@pytest.mark.parametrize(("make", "reason"), HOSTILE, ids=IDS)
def test_the_broker_refuses_to_start_with_one_line(
    short_dir, monkeypatch, capsys, make, reason
):
    path = make(short_dir)
    monkeypatch.setenv("XDG_STATE_HOME", str(short_dir / "state"))
    assert daemon.main(["--config", str(path)]) == 2
    lines = capsys.readouterr().err.splitlines()
    assert len(lines) == 1
    assert reason in lines[0]
    assert "Traceback" not in lines[0]


@pytest.mark.skipif(os.getuid() == 0, reason="root can read a mode 0 file")
@pytest.mark.parametrize(("make", "reason"), HOSTILE, ids=IDS)
def test_the_client_refuses_and_does_not_fall_back_to_the_default_socket(
    short_dir, rig, make, reason
):
    served = rig(AllowAll())
    # A broker answers at the default path, so a fallback would get a value.
    default = short_dir / "state" / "keysteward" / "run" / "keysteward.sock"
    default.parent.mkdir(parents=True)
    default.symlink_to(served.path)
    path = make(short_dir)
    env = {k: v for k, v in os.environ.items() if not k.startswith(OLD_VARIABLE_PREFIX)}
    env["KEYSTEWARD_CONFIG"] = str(path)
    env["XDG_STATE_HOME"] = str(short_dir / "state")
    result = subprocess.run(
        [*CLIENT_ARGV, "ALPHA_API_KEY"],
        capture_output=True,
        env=env,
        check=False,
    )
    assert result.returncode == 1
    assert result.stdout == b""
    assert SENTINEL.encode() not in result.stderr
    assert b"Traceback" not in result.stderr
    assert reason.encode() in result.stderr
    assert not any("service=ALPHA" in line for line in served.lines)


@socket_transport_only
def test_a_missing_config_still_uses_the_default_socket(short_dir, rig):
    served = rig(AllowAll())
    default = short_dir / "state" / "keysteward" / "run" / "keysteward.sock"
    default.parent.mkdir(parents=True)
    default.symlink_to(served.path)
    env = {k: v for k, v in os.environ.items() if not k.startswith(OLD_VARIABLE_PREFIX)}
    env["KEYSTEWARD_CONFIG"] = str(short_dir / "absent.toml")
    env["XDG_STATE_HOME"] = str(short_dir / "state")
    result = subprocess.run(
        [*CLIENT_ARGV, "ALPHA_API_KEY"], capture_output=True, env=env, check=False
    )
    assert result.returncode == 0
    assert result.stdout == f"{SENTINEL}-ALPHA_API_KEY".encode()
