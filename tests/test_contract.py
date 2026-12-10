"""The compatibility contract: the request, the answers, the codes, the paths and the hints.

Existing consumers read these by text and by path, so each is pinned to a golden
file. A rename of any of them fails a test that names it.
"""

import errno
import json
import os
import pty
import socket
import subprocess
import threading
from pathlib import Path
from typing import Dict

import pytest

from keysteward import cli, client
from keysteward import config as cfg
from keysteward import ratelimit as kratelimit
from keysteward import server as kserver
from keysteward.peer import base as pbase
from keysteward.table import KeyTable
from test_broker import (
    CLIENT_ARGV,
    SENTINEL,
    SRC,
)
from transport import socket_transport_only

GOLDEN = json.loads((Path(__file__).parent / "golden" / "contract.json").read_text())
SERVICE = "ALPHA_API_KEY"


class Refuse:
    def verify(self, conn):
        return pbase.PeerVerdict(None, 7)


def raw_exchange(path: str, payload: bytes) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(5)
        conn.connect(path)
        conn.sendall(payload)
        try:
            conn.shutdown(socket.SHUT_WR)
        except OSError as exc:
            if exc.errno != errno.ENOTCONN:
                raise
            # The server already read the request and closed its side, so
            # there is nothing more to send.  macOS raises ENOTCONN here;
            # treat it as "the server finished" and go on reading.
        data = b""
        while not data.endswith(b"\n"):
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
    return data


@socket_transport_only
def test_the_request_line_is_pinned(monkeypatch):
    seen = []

    class Spy:
        def __init__(self, *args):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def settimeout(self, value):
            pass

        def connect(self, path):
            pass

        def sendall(self, data):
            seen.append(data)

        def recv(self, size):
            return b'{"ok": false, "code": "malformed"}\n'

    monkeypatch.setattr(client.socket, "socket", Spy)
    with pytest.raises(RuntimeError):
        client.fetch(SERVICE)
    assert seen == [GOLDEN["request_line"].encode()]


def answer_for(rig, short_dir, code: str) -> bytes:
    if code == "ok":
        built = rig()
        return raw_exchange(built.path, GOLDEN["request_line"].encode())
    if code == "unknown-service":
        built = rig()
        return raw_exchange(built.path, b'{"v": 1, "service": "NOPE"}\n')
    if code == "malformed":
        built = rig()
        return raw_exchange(built.path, b"x" * 600 + b"\n")
    if code == "not-loaded":
        return raw_exchange(rig(table=KeyTable()).path, GOLDEN["request_line"].encode())
    if code == "peer-refused":
        return raw_exchange(rig(Refuse()).path, GOLDEN["request_line"].encode())
    if code == "rate-limited":
        limiter = kratelimit.RateLimiter(total=0)
        return raw_exchange(rig(clock=limiter).path, GOLDEN["request_line"].encode())
    built = rig(max_seconds=1.0)
    built.elapsed_now[0] = 5.0
    return raw_exchange(built.path, GOLDEN["request_line"].encode())


@pytest.mark.parametrize("code", list(GOLDEN["answers"]))
def test_each_answer_line_is_pinned_byte_for_byte(rig, short_dir, code):
    assert answer_for(rig, short_dir, code).decode() == GOLDEN["answers"][code]


def test_the_code_list_and_the_size_limit_are_pinned():
    # The 0.1 answer contract is pinned: the code lists without the 0.2
    # `proxy-only` code are the golden list, in order, and `proxy-only` is a
    # later addition on both sides and in no golden list.
    assert [c for c in kserver.CODES if c != "proxy-only"] == GOLDEN["codes"]
    assert [c for c in client.CODES if c != "proxy-only"] == GOLDEN["codes"]
    assert "proxy-only" in kserver.CODES
    assert "proxy-only" in client.CODES
    assert "proxy-only" not in GOLDEN["codes"]
    assert kserver.MAX_REQUEST_BYTES == GOLDEN["max_request_bytes"]


def test_the_start_hint_is_pinned():
    assert client.START_HINT == GOLDEN["start_hint"]
    assert cli.HINT == GOLDEN["start_hint"]


def serve_one(path: Path, answer: bytes) -> threading.Thread:
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    listener.listen(1)

    def run() -> None:
        conn, _ = listener.accept()
        conn.recv(4096)
        conn.sendall(answer)
        conn.close()
        listener.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


def client_run(
    path: Path, argv=None, stdout=subprocess.PIPE
) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith("KEY_BROKER")}
    env["KEY_BROKER_SOCKET"] = str(path)
    return subprocess.run(
        argv or [*CLIENT_ARGV, SERVICE],
        stdout=stdout,
        stderr=subprocess.PIPE,
        env=env,
        check=False,
    )


def client_exit_key(code: str) -> str:
    """The golden exit-code key for an answer code under the 0.2 contract."""
    return "no-key" if code in ("not-loaded", "expired") else "refused"


@pytest.mark.parametrize(
    ("code", "key"),
    [
        ("not-loaded", "not-loaded"),
        ("expired", "expired"),
        ("unknown-service", "unknown-service"),
        ("peer-refused", "peer-refused"),
        ("rate-limited", "rate-limited"),
        ("malformed", "malformed"),
    ],
)
@socket_transport_only
def test_each_client_refusal_line_and_exit_code_is_pinned(short_dir, code, key):
    path = short_dir / "c.sock"
    serve_one(path, GOLDEN["answers"][code].encode())
    result = client_run(path)
    assert result.returncode == GOLDEN["client_exit_codes"][client_exit_key(code)]
    assert result.stderr.decode() == GOLDEN["client_lines"][key] + "\n"


@socket_transport_only
def test_an_unreadable_answer_line_is_pinned(short_dir):
    path = short_dir / "c.sock"
    serve_one(path, b"not json\n")
    result = client_run(path)
    assert result.returncode == GOLDEN["client_exit_codes"]["unreadable"]
    assert result.stderr.decode() == GOLDEN["client_lines"]["unreadable"] + "\n"


@socket_transport_only
def test_the_client_line_with_no_broker_is_pinned(short_dir):
    result = client_run(short_dir / "none.sock")
    assert result.returncode == GOLDEN["client_exit_codes"]["no-broker"]
    assert result.stderr.decode() == GOLDEN["client_lines"]["no-broker"] + "\n"


@socket_transport_only
def test_a_good_answer_prints_the_value_with_no_newline(short_dir):
    path = short_dir / "c.sock"
    serve_one(path, GOLDEN["answers"]["ok"].encode())
    result = client_run(path)
    assert result.returncode == GOLDEN["client_exit_codes"]["ok"]
    assert result.stdout == f"{SENTINEL}-{SERVICE}".encode()


def test_the_client_usage_line_and_exit_code_are_pinned(short_dir):
    result = client_run(short_dir / "x", argv=CLIENT_ARGV)
    assert result.returncode == GOLDEN["client_exit_codes"]["usage"]
    assert result.stderr.decode() == GOLDEN["client_lines"]["usage"] + "\n"


def test_the_terminal_refusal_line_and_exit_code_are_pinned(short_dir):
    master, slave = pty.openpty()
    try:
        result = client_run(short_dir / "x", stdout=slave)
    finally:
        os.close(slave)
        os.close(master)
    assert result.returncode == GOLDEN["client_exit_codes"]["terminal"]
    assert result.stderr.decode() == GOLDEN["client_lines"]["terminal"] + "\n"


def expand(template: str, base: Dict[str, str]) -> str:
    return template.format(**base)


def test_the_default_paths_are_pinned(short_dir, monkeypatch):
    for name in (*GOLDEN["environment"], *GOLDEN["environment_fallback"]):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(short_dir))
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    base = {"state": f"{short_dir}/.local/state", "config": f"{short_dir}/.config"}
    paths = GOLDEN["paths"]
    assert client.socket_path() == expand(paths["socket"], base)
    assert cfg.config_path(None) == expand(paths["config"], base)
    assert cfg.status_path() == expand(paths["status"], base)
    assert cli._paths()["pid"] == expand(paths["pid"], base)


def test_the_fallback_paths_are_pinned(short_dir, monkeypatch):
    from keysteward import family

    for name in (*GOLDEN["environment"], *GOLDEN["environment_fallback"]):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(short_dir))
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    base = {"state": f"{short_dir}/.local/state", "config": f"{short_dir}/.config"}
    # Only the old family's config exists, so the old family is in force.
    old_folder = short_dir / ".config" / "key-broker"
    old_folder.mkdir(parents=True)
    (old_folder / "config.toml").write_text("")
    got = family.resolve()
    assert got.family == "old"
    assert got.other_config == expand(GOLDEN["fallback_paths"]["config"], base)
    assert got.socket.value == expand(GOLDEN["fallback_paths"]["socket"], base)
    assert got.status.value == expand(GOLDEN["fallback_paths"]["status"], base)
    assert got.pid == expand(GOLDEN["fallback_paths"]["pid"], base)


@pytest.mark.parametrize(
    "name", [*GOLDEN["environment"], *GOLDEN["environment_fallback"]]
)
def test_each_environment_variable_name_is_still_read(name):
    text = "".join(path.read_text() for path in SRC.rglob("*.py"))
    assert name in text
