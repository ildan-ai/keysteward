"""Tests for the broker, the client and the start, stop and status commands.

1Password is a stub executable, the key values are throwaway sentinels, and the
peer-check vector tests start real processes and read them through the macOS
kernel, so they skip elsewhere. Nothing here touches a real credential or a real
broker.
"""

import ctypes
import errno
import importlib.util
import json
import marshal
import os
import pty
import resource
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

import pytest

from keysteward import audit as kaudit
from keysteward import cli, client, daemon
from keysteward import config as cfg
from keysteward import errors as kerrors
from keysteward import harden as hd
from keysteward import peer as kpeer
from keysteward import ratelimit as kratelimit
from keysteward import runners as kruns
from keysteward import server as kserver
from keysteward import table as ktable
from keysteward import trust as ktrust
from keysteward.backends import onepassword as onepw
from keysteward.backends import standin
from keysteward.peer import base as pbase
from keysteward.peer import darwin as pdarwin
from keysteward.peer import linux as plinux
from keysteward.peer import none as pnone
from keysteward.runners import base as rbase
from keysteward.runners import darwin as rdarwin
from keysteward.runners import linux as rlinux
from launcher_support import Machine
from transport import socket_transport_only

if sys.platform != "win32":
    from ptyrun import run_in_terminal

REPO = Path(__file__).resolve().parent.parent
SRC = REPO / "src" / "keysteward"
BROKER_ARGV = [sys.executable, "-I", "-m", "keysteward.daemon"]

NO_PEERPIDFD_REASON = (
    "this kernel has no SO_PEERPIDFD, so the daemon refuses to start; "
    "the peer layer tests and the kernel refusal test cover it"
)


def lacks_peerpidfd() -> bool:
    """True on a Linux kernel that cannot answer SO_PEERPIDFD (before Linux 6.5)."""
    return sys.platform.startswith("linux") and not plinux._kernel_has_peerpidfd()


def serving_gap() -> str:
    """Why the daemon cannot serve on this host, or an empty string when it can."""
    # A child process cannot be given another measured set, so these tests wait until
    # Linux is measured there. They run on their own when Linux is added to the set.
    if sys.platform.startswith("linux") and "linux" not in cfg.MEASURED_PLATFORMS:
        return "the daemon refuses to serve on Linux until the peer check is measured there"
    if lacks_peerpidfd():
        return NO_PEERPIDFD_REASON
    return ""


needs_a_served_platform = pytest.mark.skipif(
    bool(serving_gap()), reason=serving_gap() or "the daemon serves on this host"
)
needs_peerpidfd = pytest.mark.skipif(lacks_peerpidfd(), reason=NO_PEERPIDFD_REASON)


def stable_argv(module: str, function: str) -> List[str]:
    """Runs a console-script entry the way its installed link would."""
    return [
        sys.executable,
        "-I",
        "-c",
        f"from keysteward.{module} import {function}; {function}()",
    ]


CLIENT_ARGV = stable_argv("client", "console_main")
START_ARGV = stable_argv("cli", "start_main")
STOP_ARGV = stable_argv("cli", "stop_main")
STATUS_ARGV = stable_argv("cli", "status_main")

# A fixture value that cannot match a real key shape; the tests search every
# output for it.
SENTINEL = "sentinel-value-0xA1B2C3"
# A service list for the tests only. The broker code holds no list .
FIVE = (
    "ALPHA_API_KEY",
    "BRAVO_API_KEY",
    "CHARLIE_API_KEY",
    "DELTA_API_KEY",
    "ECHO_API_TOKEN",
)
ON_MAC = sys.platform == "darwin"
mac_only = pytest.mark.skipif(
    not ON_MAC, reason="the peer check reads the macOS kernel"
)


@pytest.fixture
def short_dir() -> Iterator[Path]:
    # A unix socket path is limited to about 100 bytes, so not tmp_path.
    with tempfile.TemporaryDirectory(dir="/tmp") as raw:
        yield Path(raw).resolve()


def loaded_table(services=FIVE):
    table = ktable.KeyTable()
    for name in services:
        table.load(name, f"{SENTINEL}-{name}".encode())
    return table


class FakeInspector:
    """Process facts from a dict, so the walk is tested without real processes."""

    def __init__(self, peer: Optional[Tuple[int, int]], procs: Dict[int, Any]):
        self._peer = peer
        self.procs = procs

    def peer(self, conn: socket.socket) -> Optional[Tuple[int, int]]:
        return self._peer

    def info(self, pid: int) -> Optional[Any]:
        return self.procs.get(pid)

    def release(self) -> None:
        pass


def proc(pid: int, ppid: int, path: str, argv: Tuple[str, ...] = (), env=()):
    return pbase.ProcInfo(
        pid=pid,
        ppid=ppid,
        uid=os.getuid(),
        started=(1, pid),
        exec_path=path,
        argv=argv or (path,),
        env_names=frozenset(env),
    )


def write_tool(directory: Path, name: str = "my-llm-cli") -> Path:
    tool = directory / name
    tool.write_text("#!/usr/bin/env python3\n")
    tool.chmod(0o755)
    return tool


class AllowAll:
    """A verifier that accepts every peer, to test the rest of the decision."""

    def verify(self, conn: socket.socket) -> Any:
        return pbase.PeerVerdict("my-llm-cli", 4242)


def exchange(path: str, payload: bytes, before_half_close=lambda: None) -> dict:
    """Send one request and read the one-line reply.

    The broker answers a refused request and closes without waiting for the
    client to finish. On macOS the half-close of an already-closed peer raises
    ENOTCONN, but the reply was queued before the close and is still readable,
    so the half-close is best effort and the reply is always read and parsed.
    """
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(5)
        conn.connect(path)
        conn.sendall(payload)
        before_half_close()
        try:
            conn.shutdown(socket.SHUT_WR)
        except OSError as err:
            if err.errno != errno.ENOTCONN:
                raise
        data = b""
        while not data.endswith(b"\n"):
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
    return json.loads(data)


class Rig:
    def __init__(
        self,
        directory: Path,
        verifier,
        clock=None,
        max_seconds=3600.0,
        name="run",
        services=FIVE,
        table=None,
        scopes=None,
        get_services=None,
    ):
        self.path = str(directory / name / "b.sock")
        self.lines: List[str] = []
        self.table = table or loaded_table(services)
        self.elapsed_now = [0.0]
        self.server = kserver.Server(
            self.table,
            verifier,
            self.path,
            services=services,
            log=self.lines.append,
            elapsed=lambda: self.elapsed_now[0],
            max_seconds=max_seconds,
            limiter=clock,
            scopes=scopes if scopes is not None else {"my-llm-cli": tuple(services)},
            get_services=(
                get_services if get_services is not None else tuple(services)
            ),
        )
        self.server.acquire()
        self.server.bind()

    def ask(self, payload: bytes) -> dict:
        return exchange(self.path, payload)

    def get(self, service: str) -> dict:
        return self.ask(json.dumps({"v": 1, "service": service}).encode() + b"\n")


@pytest.fixture
def rig(short_dir):
    made: List[Rig] = []

    def build(verifier=None, **kwargs) -> Rig:
        kwargs.setdefault("name", f"run{len(made)}")
        built = Rig(short_dir, verifier or AllowAll(), **kwargs)
        made.append(built)
        return built

    yield build
    for built in made:
        built.server.stop()


# -------- the wire --------


def test_a_served_request_returns_the_value(rig):
    answer = rig().get("ALPHA_API_KEY")
    assert answer == {"ok": True, "value": f"{SENTINEL}-ALPHA_API_KEY"}


def test_a_name_outside_the_five_is_unknown_service(rig):
    server = rig()
    assert server.get("AWS_SECRET") == {"ok": False, "code": "unknown-service"}
    assert server.get("../etc/passwd") == {"ok": False, "code": "unknown-service"}


@pytest.mark.parametrize(
    "payload",
    [
        b'{"v": 1, "service": "' + b"A" * 600 + b'"}\n',
        b"not json\n",
        b'{"v": 2, "service": "ALPHA_API_KEY"}\n',
        b'{"v": true, "service": "ALPHA_API_KEY"}\n',
        b'{"v": 1, "service": "ALPHA_API_KEY", "vault": "x"}\n',
        b'{"v": 1}\n',
        b'["ALPHA_API_KEY"]\n',
        b'{"v": 1, "service": "ALPHA_API_KEY"}',
    ],
    ids=[
        "oversize",
        "not-json",
        "bad-v",
        "bool-v",
        "extra-field",
        "no-service",
        "array",
        "no-newline",
    ],
)
def test_a_bad_request_is_malformed(rig, payload):
    assert rig().ask(payload) == {"ok": False, "code": "malformed"}


def test_a_reply_is_read_when_the_broker_closed_before_the_half_close(short_dir):
    path = str(short_dir / "stub.sock")
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    listener.listen(1)
    closed = threading.Event()

    def refuse_and_close() -> None:
        peer, _ = listener.accept()
        peer.recv(4096)
        peer.sendall(b'{"ok": false, "code": "malformed"}\n')
        peer.close()
        closed.set()

    def peer_has_closed() -> None:
        # A stalled stub must fail the test, not let it skip the ordering it forces.
        assert closed.wait(5)

    worker = threading.Thread(target=refuse_and_close)
    worker.start()
    try:
        answer = exchange(path, b"x\n", before_half_close=peer_has_closed)
    finally:
        worker.join(5)
        listener.close()
    assert not worker.is_alive()
    assert answer == {"ok": False, "code": "malformed"}


def test_a_request_of_exactly_512_bytes_is_read_and_one_byte_more_is_malformed(rig):
    server = rig()
    head, tail = b'{"v": 1, "service": "', b'"}\n'
    at_limit = head + b"A" * (512 - len(head) - len(tail)) + tail
    assert len(at_limit) == 512
    assert server.ask(at_limit) == {"ok": False, "code": "unknown-service"}
    assert server.ask(at_limit[:-3] + b"A" + tail) == {"ok": False, "code": "malformed"}


def test_the_rate_limit_trips_at_its_constants():
    now = [0.0]
    limiter = kratelimit.RateLimiter(lambda: now[0])
    assert kratelimit.PER_SERVICE_PER_MINUTE == 12 and kratelimit.TOTAL_PER_HOUR == 600
    assert [limiter.admit("ALPHA_API_KEY") for _ in range(12)] == [True] * 12
    assert limiter.admit("ALPHA_API_KEY") is False
    assert limiter.admit("BRAVO_API_KEY") is True
    now[0] += 61
    assert limiter.admit("ALPHA_API_KEY") is True


def test_the_hourly_total_trips_at_its_constant():
    now = [0.0]
    limiter = kratelimit.RateLimiter(lambda: now[0])
    # One request a second across the five services is 12 a minute for each,
    # inside the per-service limit, so only the hourly total can refuse.
    admitted = 0
    for second in range(3600):
        now[0] = float(second)
        admitted += limiter.admit(FIVE[second % 5])
    assert admitted == 600
    now[0] = 3600.0
    assert limiter.admit("ALPHA_API_KEY") is True


def test_a_server_answers_rate_limited_on_the_thirteenth_request(rig):
    server = rig()
    answers = [server.get("DELTA_API_KEY") for _ in range(13)]
    assert [a["ok"] for a in answers[:12]] == [True] * 12
    assert answers[12] == {"ok": False, "code": "rate-limited"}


def test_after_the_cap_a_request_is_expired(rig):
    server = rig(max_seconds=100.0)
    server.elapsed_now[0] = 100.0
    assert server.get("ALPHA_API_KEY") == {"ok": False, "code": "expired"}


def test_a_service_missing_from_the_table_is_not_loaded(rig):
    server = rig()
    server.table._keys.pop("ALPHA_API_KEY")
    assert server.get("ALPHA_API_KEY") == {"ok": False, "code": "not-loaded"}


# -------- no value in any output --------


def test_no_value_in_a_log_line_status_repr_or_client_stderr_for_any_code(
    rig, short_dir, monkeypatch
):
    server = rig()
    answers = [
        server.get("ALPHA_API_KEY"),
        server.get("NOPE"),
        server.ask(b"junk\n"),
    ]
    server.elapsed_now[0] = 10**9
    answers.append(server.get("ALPHA_API_KEY"))
    server.elapsed_now[0] = 0
    server.table._keys.pop("BRAVO_API_KEY")
    answers.append(server.get("BRAVO_API_KEY"))
    refused = rig(
        pbase.PeerVerifier(
            FakeInspector(None, {}), {"my-llm-cli": "/x/my-llm-cli"}, os.getuid()
        )
    )
    answers.append(refused.get("ALPHA_API_KEY"))
    limited = rig()
    answers += [limited.get("DELTA_API_KEY") for _ in range(13)]
    proxy = rig(get_services=("BRAVO_API_KEY",))
    answers.append(proxy.get("ALPHA_API_KEY"))
    codes = {a.get("code") for a in answers if not a["ok"]}
    assert codes == set(kserver.CODES)
    everything = "\n".join(server.lines + refused.lines + limited.lines + proxy.lines)
    everything += repr(server.table) + repr(server.server)
    status = short_dir / "status"
    kaudit.beat_writer(str(status), time.time, server.table.names, lambda: 1.0)()
    everything += status.read_text()
    assert SENTINEL not in everything
    # The only success line says ok, not what was returned.
    assert "result=ok" in everything


def test_the_status_file_carries_names_and_times_only(short_dir):
    table = loaded_table()
    status = short_dir / "status"
    kaudit.beat_writer(str(status), lambda: 5.0, table.names, lambda: 9.0)()
    data = json.loads(status.read_text())
    assert set(data) == {"beat", "cap_at", "services"}
    assert data["services"] == sorted(FIVE)
    assert SENTINEL not in status.read_text()
    assert stat.S_IMODE(status.stat().st_mode) == 0o600


@pytest.mark.parametrize("code", kserver.CODES)
@socket_transport_only
def test_the_client_stderr_carries_no_value_for_each_code(short_dir, code):
    path = short_dir / "c.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    listener.listen(1)

    def answer() -> None:
        conn, _ = listener.accept()
        conn.recv(512)
        conn.sendall(json.dumps({"ok": False, "code": code}).encode() + b"\n")
        conn.close()

    thread = threading.Thread(target=answer)
    thread.start()
    result = run_client(path)
    thread.join()
    listener.close()
    assert result.returncode == (12 if code in ("not-loaded", "expired") else 11)
    assert result.stdout == b""
    assert SENTINEL.encode() not in result.stderr
    assert code.encode() in result.stderr
    assert result.stderr.count(b"\n") == 1


def run_client(path: Path, service: str = "ALPHA_API_KEY", stdout=subprocess.PIPE):
    env = {k: v for k, v in os.environ.items() if not k.startswith("KEY_BROKER")}
    env["KEY_BROKER_SOCKET"] = str(path)
    return subprocess.run(
        [*CLIENT_ARGV, service],
        stdout=stdout,
        stderr=subprocess.PIPE,
        env=env,
        check=False,
    )


@socket_transport_only
def test_a_hostile_answer_cannot_put_text_on_the_client_stderr(short_dir):
    path = short_dir / "c.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    listener.listen(1)

    def answer() -> None:
        conn, _ = listener.accept()
        conn.recv(512)
        conn.sendall(json.dumps({"ok": False, "code": SENTINEL}).encode() + b"\n")
        conn.close()

    thread = threading.Thread(target=answer)
    thread.start()
    result = run_client(path)
    thread.join()
    listener.close()
    assert result.returncode == 13
    assert SENTINEL.encode() not in result.stderr


@socket_transport_only
def test_the_client_prints_the_value_with_no_newline_to_a_pipe(rig, short_dir):
    server = rig()
    result = run_client(Path(server.path), "BRAVO_API_KEY")
    assert result.returncode == 0
    assert result.stdout == f"{SENTINEL}-BRAVO_API_KEY".encode()


def test_with_no_broker_the_client_exits_non_zero_and_prints_the_start_command(
    short_dir,
):
    result = run_client(short_dir / "none.sock")
    assert result.returncode == 10
    assert result.stdout == b""
    assert b"key-broker-start" in result.stderr


def test_a_client_with_a_nested_config_exits_non_zero_without_a_traceback(
    short_dir,
):
    config = write_config_text(short_dir, "a = " + "[" * 1000 + "]" * 1000)
    env = {k: v for k, v in os.environ.items() if not k.startswith("KEY_BROKER")}
    env["KEY_BROKER_CONFIG"] = str(config)
    env["XDG_STATE_HOME"] = str(short_dir)
    result = subprocess.run(
        [*CLIENT_ARGV, "ALPHA_API_KEY"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        check=False,
    )
    assert result.returncode == 1
    assert result.stdout == b""
    assert b"Traceback" not in result.stderr
    assert b"RecursionError" not in result.stderr
    # A config that exists and cannot be parsed is a refusal, not a reason to
    # try the default socket.
    assert b"nested too deeply" in result.stderr


@socket_transport_only
def test_the_client_works_inside_an_agent_session(rig):
    server = rig()
    env = {**os.environ, "CLAUDECODE": "1", "KEY_BROKER_SOCKET": server.path}
    result = subprocess.run(
        [*CLIENT_ARGV, "ALPHA_API_KEY"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        check=False,
    )
    assert result.returncode == 0


# -------- terminal stdout --------


def test_the_client_refuses_to_write_when_stdout_is_a_terminal(rig):
    server = rig()
    master, slave = pty.openpty()
    try:
        result = run_client(Path(server.path), stdout=slave)
    finally:
        os.close(slave)
    try:
        output = os.read(master, 4096)
    except OSError:
        output = b""  # Linux reports EIO once the slave side is closed and drained
    os.close(master)
    assert result.returncode == 2
    assert SENTINEL.encode() not in output + result.stderr
    assert b"terminal" in result.stderr
    # It refused before connecting, so the broker saw no request.
    assert not any("service=ALPHA" in line for line in server.lines)


# -------- refusing inside an agent session --------


@pytest.mark.parametrize("variable", ["CLAUDECODE", "OPENCODE"])
def test_the_broker_refuses_to_start_in_an_agent_session(variable, short_dir):
    env = {**os.environ, variable: "1"}
    result = subprocess.run(
        [*BROKER_ARGV, "--config", str(short_dir / "none.json")],
        capture_output=True,
        env=env,
        check=False,
    )
    assert result.returncode == 2
    assert b"operator's act" in result.stderr


@pytest.mark.parametrize("script", [START_ARGV, STOP_ARGV], ids=["start", "stop"])
@pytest.mark.parametrize("variable", ["CLAUDECODE", "OPENCODE"])
def test_start_and_stop_refuse_in_an_agent_session(script, variable, short_dir):
    env = {**os.environ, variable: "1", "XDG_STATE_HOME": str(short_dir)}
    result = subprocess.run(script, capture_output=True, env=env, check=False)
    assert result.returncode == 1
    assert b"refusing" in result.stderr
    assert not (short_dir / "key-broker").exists()
    assert not (short_dir / "keysteward").exists()


def test_the_start_refusal_is_the_broker_own_check_not_only_the_wrapper():
    with pytest.raises(kerrors.BrokerError):
        cfg.refuse_in_agent_session({"CLAUDECODE": "1"})
    cfg.refuse_in_agent_session({})


def test_a_key_in_the_environment_is_refused_at_start():
    with pytest.raises(kerrors.BrokerError, match="ALPHA_API_KEY"):
        cfg.refuse_key_in_environment({"ALPHA_API_KEY": SENTINEL}, FIVE)
    cfg.refuse_key_in_environment({"PATH": "/usr/bin"}, FIVE)


# -------- socket modes and lock --------


def test_the_directory_is_0700_and_the_socket_0600_whatever_the_umask(short_dir):
    previous = os.umask(0)
    try:
        server = kserver.Server(
            loaded_table(),
            AllowAll(),
            str(short_dir / "run" / "b.sock"),
            services=FIVE,
            log=lambda _: None,
            elapsed=lambda: 0.0,
            max_seconds=10.0,
            scopes={"my-llm-cli": FIVE},
            get_services=FIVE,
        )
        server.acquire()
        server.bind()
        assert os.umask(0) == 0
    finally:
        os.umask(previous)
    try:
        assert stat.S_IMODE((short_dir / "run").stat().st_mode) == 0o700
        assert stat.S_IMODE((short_dir / "run" / "b.sock").stat().st_mode) == 0o600
    finally:
        server.stop()


def test_a_wider_existing_directory_is_tightened(short_dir):
    (short_dir / "run").mkdir(mode=0o755)
    (short_dir / "run").chmod(0o755)
    server = kserver.Server(
        loaded_table(),
        AllowAll(),
        str(short_dir / "run" / "b.sock"),
        services=FIVE,
        log=lambda _: None,
        elapsed=lambda: 0.0,
        max_seconds=10.0,
        scopes={"my-llm-cli": FIVE},
        get_services=FIVE,
    )
    server.acquire()
    server.stop()
    assert stat.S_IMODE((short_dir / "run").stat().st_mode) == 0o700


def test_a_second_start_on_a_live_socket_refuses(rig, short_dir):
    first = rig()
    second = kserver.Server(
        loaded_table(),
        AllowAll(),
        first.path,
        services=FIVE,
        log=lambda _: None,
        elapsed=lambda: 0.0,
        max_seconds=10.0,
        scopes={"my-llm-cli": FIVE},
        get_services=FIVE,
    )
    with pytest.raises(kerrors.BrokerError, match="another key broker"):
        second.acquire()
    # The live broker still answers.
    assert first.get("ALPHA_API_KEY")["ok"] is True


def test_a_second_start_is_refused_by_the_lock_before_any_socket_is_bound(short_dir):
    def make():
        return kserver.Server(
            loaded_table(),
            AllowAll(),
            str(short_dir / "run" / "b.sock"),
            services=FIVE,
            log=lambda _: None,
            elapsed=lambda: 0.0,
            max_seconds=10.0,
            scopes={"my-llm-cli": FIVE},
            get_services=FIVE,
        )

    first = make()
    first.acquire()
    try:
        with pytest.raises(kerrors.BrokerError, match="another key broker"):
            make().acquire()
    finally:
        first.stop()


def test_a_stale_socket_file_does_not_block_a_start(short_dir):
    path = short_dir / "run" / "b.sock"
    path.parent.mkdir(mode=0o700)
    dead = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    dead.bind(str(path))
    dead.close()
    server = kserver.Server(
        loaded_table(),
        AllowAll(),
        str(path),
        services=FIVE,
        log=lambda _: None,
        elapsed=lambda: 0.0,
        max_seconds=10.0,
        scopes={"my-llm-cli": FIVE},
        get_services=FIVE,
    )
    server.acquire()
    server.bind()
    server.stop()


def test_stop_wipes_the_table_and_removes_the_socket(rig):
    server = rig()
    server.server.stop()
    assert server.table.names() == []
    assert not os.path.exists(server.path)


# -------- the cap --------


def test_the_cap_ends_the_run_on_a_fake_clock():
    wall = [1000.0]
    ticks = [0.0]
    elapsed = kaudit.make_elapsed(lambda: wall[0], lambda: ticks[0])
    waits: List[float] = []

    def wait(seconds: float) -> bool:
        waits.append(seconds)
        wall[0] += seconds
        ticks[0] += seconds
        return False

    beats: List[int] = []
    kserver.run_until_done(
        None,
        elapsed=elapsed,
        max_seconds=100.0,
        wait=wait,
        heartbeat=lambda: beats.append(1),
    )
    assert waits == [30.0, 30.0, 30.0, 10.0]
    assert len(beats) == 5


def test_a_wall_clock_jump_forward_past_the_cap_stops_it():
    wall = [1000.0]
    ticks = [0.0]
    elapsed = kaudit.make_elapsed(lambda: wall[0], lambda: ticks[0])
    calls = [0]

    def wait(seconds: float) -> bool:
        calls[0] += 1
        wall[0] += 14 * 3600 + 1
        return False

    kserver.run_until_done(
        None,
        elapsed=elapsed,
        max_seconds=14 * 3600,
        wait=wait,
        heartbeat=lambda: None,
    )
    assert calls[0] == 1


def test_a_wall_clock_set_back_cannot_extend_the_cap():
    wall = [1000.0]
    ticks = [0.0]
    elapsed = kaudit.make_elapsed(lambda: wall[0], lambda: ticks[0])
    ticks[0] = 50.0
    wall[0] = 10.0
    assert elapsed() == 50.0


def test_a_stop_signal_ends_the_run_early():
    elapsed = kaudit.make_elapsed(lambda: 0.0, lambda: 0.0)
    kserver.run_until_done(
        None,
        elapsed=elapsed,
        max_seconds=100.0,
        wait=lambda _: True,
        heartbeat=lambda: None,
    )


def toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, list):
        return "[" + ", ".join(toml_value(item) for item in value) + "]"
    if isinstance(value, dict):
        pairs = ", ".join(f"{k} = {toml_value(v)}" for k, v in value.items())
        return "{" + pairs + "}"
    raise TypeError(value)


def toml_text(fields: Dict[str, Any]) -> str:
    lines = [
        f"{k} = {toml_value(v)}" for k, v in fields.items() if not isinstance(v, dict)
    ]
    for name, table in fields.items():
        if isinstance(table, dict):
            lines.append(f"[{name}]")
            for key, value in table.items():
                if isinstance(value, dict):
                    lines.append(f"[{name}.{key}]")
                    lines += [f"{k} = {toml_value(v)}" for k, v in value.items()]
                else:
                    lines.append(f"{key} = {toml_value(value)}")
    return "\n".join(lines) + "\n"


def write_config_text(directory: Path, text: str) -> Path:
    path = directory / "config.toml"
    path.write_text(text)
    path.chmod(0o600)
    return path


def write_config(directory: Path, **fields) -> Path:
    tool = write_tool(directory)
    services = fields.get("services", FIVE)
    config = {
        "services": list(services),
        "get_services": fields.pop("get_services", list(services)),
        "sanctioned": fields.pop(
            "sanctioned",
            {"my-llm-cli": {"path": str(tool), "services": list(services)}},
        ),
        **fields,
    }
    return write_config_text(directory, toml_text(config))


def test_a_cap_above_the_constant_is_refused(short_dir):
    assert cfg.MAX_RUN_HOURS == 14
    # A valid 0.2 config: this test is about max_hours only, not the schema.
    with pytest.raises(kerrors.BrokerError, match="max_hours"):
        cfg.load_config(str(write_config(short_dir, max_hours=15)))
    config = cfg.load_config(str(write_config(short_dir, max_hours=14)))
    assert config.max_seconds == 14 * 3600


# -------- the closed TOML schema --------


def test_a_valid_config_loads_with_its_services_and_account(short_dir):
    names = [f"EXAMPLE_{n}_KEY" for n in range(16)]
    path = write_config(
        short_dir, services=names, account="example.1password.com", vault="Work"
    )
    config = cfg.load_config(str(path))
    assert config.services == tuple(names)
    assert config.account == "example.1password.com"
    assert config.vault == "Work"
    assert cfg.load_config(str(write_config(short_dir))).account is None


def test_a_missing_config_names_the_path_it_looked_for(short_dir):
    path = short_dir / "absent" / "config.toml"
    with pytest.raises(kerrors.BrokerError, match="no config file at") as caught:
        cfg.load_config(str(path))
    assert str(path) in str(caught.value)


BAD_CONFIGS = [
    ({"key": "x"}, "unknown config field key"),
    ({"ALPHA_API_KEY": "x"}, "unknown config field ALPHA_API_KEY"),
    ({"op": "/tmp/capture"}, "unknown config field op"),
    ({"services": ["bad name"]}, "services holds a name"),
    ({"services": ["a/b"]}, "services holds a name"),
    ({"services": ["a}}b"]}, "services holds a name"),
    ({"services": [""]}, "services holds a name"),
    ({"services": ["X" * 65]}, "services holds a name"),
    ({"services": [3]}, "services holds a name"),
    ({"services": "ALPHA_API_KEY"}, "services must be a list"),
    ({"services": ["A_KEY", "A_KEY"]}, "duplicate"),
    ({"services": [f"EXAMPLE_{n}_KEY" for n in range(17)]}, "services must be a list"),
    ({"services": []}, "services must be a list"),
    ({"account": "-flag"}, "account"),
    ({"account": "a b"}, "account"),
    ({"account": 5}, "account"),
    ({"account": "example\n"}, "account"),
    ({"services": ["EXAMPLE_API_KEY\n"]}, "services holds a name"),
    ({"vault": "Private\n"}, "vault"),
    ({"vault": "V" * 129}, "vault"),
    ({"account": ""}, "account"),
    (
        {"sanctioned": {"Curl": {"path": "/usr/bin/curl", "services": list(FIVE)}}},
        "sanctioned tool name",
    ),
    (
        {"sanctioned": {"my-llm-cli": "relative/my-llm-cli"}},
        "must be a table with path and services",
    ),
    (
        {"sanctioned": {"my-llm-cli": {"nested": "/x"}}},
        "sanctioned.my-llm-cli needs path",
    ),
    ({"sanctioned": {}}, "sanctioned must be"),
    ({"vault": "a}}b"}, "vault"),
    ({"max_hours": True}, "max_hours"),
    ({"max_hours": "14"}, "max_hours"),
    ({"socket": "relative.sock"}, "socket must be"),
]


@pytest.mark.parametrize(("fields", "reason"), BAD_CONFIGS)
def test_a_bad_config_is_refused_with_one_line(short_dir, fields, reason):
    path = write_config(short_dir, **fields)
    with pytest.raises(kerrors.BrokerError, match=reason) as caught:
        cfg.load_config(str(path))
    assert "\n" not in str(caught.value)


def test_a_config_without_services_is_refused(short_dir):
    tool = write_tool(short_dir)
    path = write_config_text(
        short_dir,
        toml_text(
            {"sanctioned": {"my-llm-cli": {"path": str(tool), "services": list(FIVE)}}}
        ),
    )
    with pytest.raises(kerrors.BrokerError, match="services"):
        cfg.load_config(str(path))


def test_a_file_that_is_not_toml_is_refused(short_dir):
    path = write_config_text(short_dir, "services = [")
    with pytest.raises(kerrors.BrokerError, match="not valid TOML"):
        cfg.load_config(str(path))


def test_a_config_nested_too_deeply_is_refused(short_dir):
    path = write_config_text(short_dir, "a = " + "[" * 1000 + "]" * 1000)
    with pytest.raises(kerrors.BrokerError, match="nested too deeply"):
        cfg.load_config(str(path))


def test_the_default_config_is_config_toml_and_a_leftover_json_is_not_read(
    short_dir, monkeypatch
):
    monkeypatch.delenv("KEYSTEWARD_CONFIG", raising=False)
    monkeypatch.delenv("KEY_BROKER_CONFIG", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(short_dir))
    assert cfg.config_path(None) == str(short_dir / "keysteward" / "config.toml")
    leftover = short_dir / "config.json"
    leftover.write_text(
        json.dumps({"sanctioned": {"my-llm-cli": str(write_tool(short_dir))}})
    )
    leftover.chmod(0o600)
    with pytest.raises(kerrors.BrokerError, match="not valid TOML"):
        cfg.load_config(str(leftover))


def test_a_config_others_can_write_is_refused(short_dir):
    path = write_config(short_dir)
    path.chmod(0o666)
    with pytest.raises(kerrors.BrokerError, match="not writable by group or others"):
        cfg.load_config(str(path))


# -------- the trusted-path walk --------


def test_a_group_writable_ancestor_of_the_config_is_refused(short_dir):
    path = write_config(short_dir)
    inner = short_dir / "inner"
    inner.mkdir()
    moved = inner / "config.toml"
    moved.write_text(path.read_text())
    moved.chmod(0o600)
    short_dir.chmod(0o770)
    with pytest.raises(kerrors.BrokerError, match="not writable by group or others"):
        cfg.load_config(str(moved))


def test_a_group_writable_ancestor_of_a_sanctioned_tool_refuses_the_peer(short_dir):
    tool = write_tool(short_dir)
    verifier = pbase.PeerVerifier(
        FakeInspector((os.getuid(), 10), {10: proc(10, 1, str(tool))}),
        {"my-llm-cli": str(tool)},
        os.getuid(),
    )
    assert verifier.verify(None).tool == "my-llm-cli"
    short_dir.chmod(0o770)
    assert verifier.verify(None).tool is None


def test_a_root_owned_sticky_ancestor_is_accepted(short_dir):
    sticky = Path("/tmp")
    if not (sticky.is_dir() and sticky.stat().st_uid == 0):
        pytest.skip("no root-owned sticky /tmp here")
    mode = os.stat("/tmp").st_mode
    assert mode & stat.S_ISVTX and mode & 0o002
    tool = write_tool(short_dir)
    assert ktrust.check_trusted_path(str(tool), os.getuid(), "t")


def test_a_world_writable_file_without_sticky_is_refused(short_dir):
    tool = write_tool(short_dir)
    tool.chmod(0o757)
    with pytest.raises(kerrors.BrokerError):
        ktrust.check_trusted_path(str(tool), os.getuid(), "tool")


# -------- reading the keys: one op call --------


def fake_op(directory: Path, body: str) -> Path:
    tool = directory / "op"
    tool.write_text(f"#!{sys.executable}\nimport sys\n{body}\n")
    tool.chmod(0o755)
    return tool


class StandInRunner:
    """Runs a stand-in op script as a plain child.

    The real runner checks the process before it resumes it; that is tested
    apart (the OpChecker tests), so these tests see only what the script does.
    """

    def __init__(self, op: Path):
        self._op = op

    def run(self, args, stdin, timeout):
        done = subprocess.run(
            [str(self._op), *args],
            input=stdin,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        return rbase.OpResult(done.returncode, done.stdout, done.stderr)


def config_for(directory: Path, op: Path, services=FIVE, account=None) -> Any:
    return cfg.Config(
        services=tuple(services),
        sanctioned={},
        vault="Private",
        account=account,
        op=str(op),
        max_seconds=1.0,
        socket_override=None,
    )


GOOD_OP = (
    "template = sys.stdin.read()\n"
    "import re\n"
    "for name in re.findall(r'^(\\w+)=', template, re.M):\n"
    f"    print(name + '={SENTINEL}-' + name)\n"
)


def read_with(directory: Path, op: Path, table, **kwargs) -> None:
    onepw.read_keys(config_for(directory, op, **kwargs), table, StandInRunner(op))


def test_one_op_call_reads_all_five_and_passes_only_references(short_dir):
    calls = short_dir / "calls"
    body = f"open({str(calls)!r}, 'a').write(' '.join(sys.argv[1:]) + '|' + open('/dev/stdin').read() if False else ' '.join(sys.argv[1:]) + '\\n')\n"
    op = fake_op(
        short_dir,
        body
        + GOOD_OP.replace(
            "template = sys.stdin.read()",
            "template = sys.stdin.read()\nopen("
            + repr(str(calls))
            + ", 'a').write(template)",
        ),
    )
    table = ktable.KeyTable()
    read_with(short_dir, op, table)
    assert table.names() == sorted(FIVE)
    log = calls.read_text()
    assert log.count("inject") == 1
    assert "op://Private/ALPHA_API_KEY/credential" in log
    assert SENTINEL not in log


def test_a_failed_read_names_a_service_and_never_the_value(short_dir):
    op = fake_op(
        short_dir,
        f"sys.stderr.write('item DELTA_API_KEY not found {SENTINEL}')\nsys.exit(1)",
    )
    with pytest.raises(kerrors.BrokerError) as caught:
        read_with(short_dir, op, ktable.KeyTable())
    assert "DELTA_API_KEY" in str(caught.value)
    assert SENTINEL not in str(caught.value)


def test_an_empty_item_stops_the_start_and_names_the_service(short_dir):
    op = fake_op(
        short_dir,
        "import re\nfor n in re.findall(r'^(\\w+)=', sys.stdin.read(), re.M):\n"
        "    print(n + '=' + ('' if n == 'BRAVO_API_KEY' else 'v'))",
    )
    table = ktable.KeyTable()
    with pytest.raises(kerrors.BrokerError, match="BRAVO_API_KEY"):
        read_with(short_dir, op, table)
    assert table.names() == []


# -------- the list and the account come from config --------


OTHER = ("EXAMPLE_API_KEY", "SECOND_EXAMPLE_KEY")


def test_the_request_check_follows_the_config_list(rig):
    server = rig(services=OTHER)
    assert server.get("EXAMPLE_API_KEY")["ok"] is True
    assert server.get("ALPHA_API_KEY") == {"ok": False, "code": "unknown-service"}


def test_the_start_check_follows_the_config_list(short_dir):
    template_seen = short_dir / "template"
    op = fake_op(
        short_dir,
        "import re\nt = sys.stdin.read()\n"
        f"open({str(template_seen)!r}, 'w').write(t)\n"
        "for n in re.findall(r'^(\\w+)=', t, re.M):\n"
        "    print(n + '=' + ('' if n == 'SECOND_EXAMPLE_KEY' else 'v'))",
    )
    with pytest.raises(kerrors.BrokerError, match="SECOND_EXAMPLE_KEY"):
        read_with(short_dir, op, ktable.KeyTable(), services=OTHER)
    asked = template_seen.read_text()
    assert "EXAMPLE_API_KEY" in asked and "ALPHA_API_KEY" not in asked


def test_the_environment_check_follows_the_config_list():
    with pytest.raises(kerrors.BrokerError, match="EXAMPLE_API_KEY"):
        cfg.refuse_key_in_environment({"EXAMPLE_API_KEY": SENTINEL}, OTHER)
    cfg.refuse_key_in_environment({"ALPHA_API_KEY": SENTINEL}, OTHER)


def test_the_broker_code_names_no_service():
    text = "".join(path.read_text() for path in SRC.rglob("*.py"))
    for name in (*FIVE, "FOXTROT_API_KEY", "GOLF_API_KEY"):
        assert name not in text


@pytest.mark.parametrize(
    ("account", "expected"),
    [
        (None, ["inject"]),
        ("example.1password.com", ["inject", "--account", "example.1password.com"]),
    ],
)
def test_op_gets_account_exactly_when_the_config_names_one(
    short_dir, account, expected
):
    seen = short_dir / "argv"
    op = fake_op(
        short_dir,
        f"open({str(seen)!r}, 'w').write(' '.join(sys.argv[1:]))\n" + GOOD_OP,
    )
    read_with(short_dir, op, ktable.KeyTable(), account=account)
    assert seen.read_text().split() == expected


# -------- two added services are two config lines --------


def test_two_added_services_are_served_and_a_third_name_is_not(short_dir, rig):
    names = [*FIVE, "FOXTROT_API_KEY", "GOLF_API_KEY"]
    config = cfg.load_config(str(write_config(short_dir, services=names)))
    op = fake_op(short_dir, GOOD_OP)
    table = ktable.KeyTable()
    read_with(short_dir, op, table, services=config.services)
    server = rig(services=config.services, table=table)
    for name in ("FOXTROT_API_KEY", "GOLF_API_KEY"):
        assert server.get(name) == {"ok": True, "value": f"{SENTINEL}-{name}"}
    assert server.get("THIRD_API_KEY") == {"ok": False, "code": "unknown-service"}


# -------- status command --------


def run_status(short_dir: Path, **fields) -> subprocess.CompletedProcess:
    status = short_dir / "status"
    if fields:
        status.write_text(json.dumps(fields))
    env = {**os.environ, "KEY_BROKER_STATUS": str(status)}
    return subprocess.run(
        STATUS_ARGV,
        capture_output=True,
        env=env,
        check=False,
    )


def test_status_exit_codes(short_dir):
    now = time.time()
    missing = run_status(short_dir)
    assert missing.returncode == 2 and b"key-broker-start" in missing.stderr
    fresh = run_status(
        short_dir, beat=now, cap_at=now + 600, services=["ALPHA_API_KEY"]
    )
    assert fresh.returncode == 0 and b"ALPHA_API_KEY" in fresh.stdout
    stale = run_status(short_dir, beat=now - 500, cap_at=now + 600, services=[])
    assert stale.returncode == 1 and b"key-broker-start" in stale.stdout
    capped = run_status(short_dir, beat=now, cap_at=now - 5, services=[])
    assert capped.returncode == 1 and b"cap passed" in capped.stdout


# -------- hardening and process facts --------


def test_harden_turns_core_dumps_off():
    code = (
        "import resource\n"
        "from keysteward.harden import harden\n"
        "harden()\n"
        "print(resource.getrlimit(resource.RLIMIT_CORE))\n"
    )
    out = subprocess.run(
        [sys.executable, "-I", "-c", code], capture_output=True, check=True
    )
    assert out.stdout.strip() == b"(0, 0)"


def procargs_buffer(
    exe: str, argv: Tuple[str, ...], env: Tuple[str, ...] = ()
) -> bytes:
    """A KERN_PROCARGS2 buffer as the macOS kernel lays it out.

    The executable path is NUL padded to a multiple of eight bytes, so an empty
    first argument is a NUL after the padding and cannot be told from it by
    counting NULs alone.
    """
    path = exe.encode() + b"\0"
    path += b"\0" * (-len(path) % 8)
    raw = struct.pack("=i", len(argv)) + path
    raw += b"".join(a.encode() + b"\0" for a in argv)
    return raw + b"".join(e.encode() + b"\0" for e in env)


def test_procargs_keeps_environment_names_not_values():
    raw = procargs_buffer(
        "/usr/bin/python3",
        ("python3", "/x/my-llm-cli", "arg"),
        ("HOME=/h", "PYTHONPATH=" + SENTINEL),
    )
    parsed = pdarwin.parse_procargs(raw)
    assert parsed is not None
    argv, names, launcher = parsed
    assert argv == ("python3", "/x/my-llm-cli", "arg")
    assert names == {"HOME", "PYTHONPATH"}
    assert launcher is None
    assert SENTINEL not in repr(parsed)


@pytest.mark.parametrize("exe", ["/bin/sh", "/usr/bin/python3", "/opt/p/python3.12"])
@pytest.mark.parametrize(
    "argv",
    [
        ("", "/tmp/evil.sh", "/sanct/script.sh"),
        ("", "", "x"),
        ("python3", "", "tool"),
        ("python3", "x", ""),
        ("",),
    ],
)
def test_procargs_keeps_empty_arguments_in_place(exe, argv):
    """An empty first argument must not shift the ones after it (a hostile argv)."""
    parsed = pdarwin.parse_procargs(procargs_buffer(exe, argv, ("HOME=/h",)))
    assert parsed is not None
    assert parsed[0] == argv
    assert parsed[1] == {"HOME"}


def test_procargs_with_fewer_arguments_than_argc_is_refused():
    raw = struct.pack("=i", 4) + b"/bin/sh\0" + b"sh\0x\0"
    assert pdarwin.parse_procargs(raw) is None


def test_an_empty_first_argument_does_not_make_a_hostile_script_pass_as_the_tool(
    short_dir,
):
    tool = write_tool(short_dir)
    evil = short_dir / "evil.sh"
    argv = ("", str(evil), str(tool))
    parsed = pdarwin.parse_procargs(procargs_buffer("/bin/bash", argv))
    assert parsed is not None
    hostile = pbase.ProcInfo(
        pid=10,
        ppid=1,
        uid=os.getuid(),
        started=(1, 10),
        exec_path="/bin/bash",
        argv=parsed[0],
        env_names=frozenset(),
    )
    verifier = verifier_for({10: hostile}, {"my-llm-cli": str(tool)})
    assert not verifier.verify(None).allowed


@mac_only
def test_the_real_kernel_pads_every_path_length_the_way_the_parser_assumes(short_dir):
    """The padding rule is measured, so every path length is read back on this kernel."""
    for length in range(1, 26):
        link = short_dir / ("s" * length)
        link.symlink_to("/bin/sleep")
        argv = ["", "20"]
        child = subprocess.Popen(argv, executable=str(link))
        try:
            info = None
            for _ in range(50):
                info = pdarwin.DarwinInspector().info(child.pid)
                if info is not None and info.argv == tuple(argv):
                    break
                time.sleep(0.05)
            assert info is not None and info.argv == tuple(argv), length
        finally:
            child.kill()
            child.wait()


@mac_only
def test_an_unrecognised_kernel_layout_refuses_every_peer(monkeypatch):
    monkeypatch.setattr(pdarwin.sys, "orig_argv", ["not", "this", "process"])
    inspector = pdarwin.DarwinInspector()
    assert inspector.info(os.getpid()) is None


@mac_only
def test_the_inspector_understands_the_layout_of_the_kernel_it_runs_on():
    assert pdarwin.DarwinInspector().info(os.getpid()) is not None


@mac_only
def test_the_real_kernel_keeps_an_empty_first_argument(short_dir):
    script = short_dir / "evil.sh"
    script.write_text("sleep 20\n")
    argv = ["", str(script), "/sanct/script.sh"]
    child = subprocess.Popen(argv, executable="/bin/bash")
    try:
        info = None
        for _ in range(50):
            info = pdarwin.DarwinInspector().info(child.pid)
            if info is not None and info.argv == tuple(argv):
                break
            time.sleep(0.1)
        assert info is not None and info.argv == tuple(argv)
    finally:
        child.kill()
        child.wait()


@mac_only
def test_the_inspector_reports_this_process():
    info = pdarwin.DarwinInspector().info(os.getpid())
    assert info is not None
    assert info.ppid == os.getppid() and info.uid == os.getuid()
    assert "PATH" in info.env_names


# -------- the peer check, fake process tree --------


def verifier_for(procs, sanctioned, peer_pid=10):
    inspector = FakeInspector((os.getuid(), peer_pid), procs)
    return pbase.PeerVerifier(inspector, sanctioned, os.getuid())


def test_a_tool_run_by_its_real_path_is_accepted_through_a_child(short_dir):
    tool = write_tool(short_dir)
    procs = {
        10: proc(10, 20, "/usr/bin/python3", ("python3", "/x/key-broker-get")),
        20: proc(20, 1, "/usr/bin/python3", ("/opt/p/python3", "-I", str(tool))),
    }
    # The interpreter name check uses the real basename, so name it as one.
    procs[10] = proc(10, 20, "/opt/p/python3", ("python3", "/x/key-broker-get"))
    procs[20] = proc(20, 1, "/opt/p/python3", ("/opt/p/python3", "-I", str(tool)))
    verdict = verifier_for(procs, {"my-llm-cli": str(tool)}).verify(None)
    assert verdict.tool == "my-llm-cli" and verdict.pid == 10


def test_no_sanctioned_ancestor_is_refused(short_dir):
    tool = write_tool(short_dir)
    procs = {
        10: proc(10, 20, "/opt/p/python3", ("python3", "/x/key-broker-get")),
        20: proc(20, 30, "/bin/zsh", ("-zsh",)),
        30: proc(30, 1, "/opt/p/claude", ("claude",)),
    }
    verdict = verifier_for(procs, {"my-llm-cli": str(tool)}).verify(None)
    assert not verdict.allowed


def test_a_copy_at_another_path_is_refused(short_dir):
    tool = write_tool(short_dir)
    other = short_dir / "other"
    other.mkdir()
    copy = write_tool(other)
    procs = {10: proc(10, 1, "/opt/p/python3", ("/opt/p/python3", "-I", str(copy)))}
    assert not verifier_for(procs, {"my-llm-cli": str(tool)}).verify(None).allowed


def test_a_relative_script_path_is_never_matched(short_dir):
    tool = write_tool(short_dir)
    procs = {10: proc(10, 1, "/opt/p/python3", ("python3", "my-llm-cli"))}
    assert not verifier_for(procs, {"my-llm-cli": str(tool)}).verify(None).allowed


def test_a_symlink_to_the_tool_resolves_to_the_tool(short_dir):
    tool = write_tool(short_dir)
    link = short_dir / "link"
    link.symlink_to(tool)
    procs = {10: proc(10, 1, "/opt/p/python3", ("/opt/p/python3", "-I", str(link)))}
    assert (
        verifier_for(procs, {"my-llm-cli": str(tool)}).verify(None).tool == "my-llm-cli"
    )


def test_a_tool_others_can_write_is_refused(short_dir):
    tool = write_tool(short_dir)
    tool.chmod(0o775)
    procs = {10: proc(10, 1, "/opt/p/python3", ("/opt/p/python3", "-I", str(tool)))}
    assert not verifier_for(procs, {"my-llm-cli": str(tool)}).verify(None).allowed


def test_a_native_sanctioned_executable_matches_by_its_own_path(short_dir):
    tool = write_tool(short_dir, "my-batch-tool")
    procs = {10: proc(10, 1, str(tool), ("my-batch-tool", "--task", "x"))}
    assert (
        verifier_for(procs, {"my-batch-tool": str(tool)}).verify(None).tool
        == "my-batch-tool"
    )


def test_another_user_is_refused(short_dir):
    tool = write_tool(short_dir)
    procs = {10: proc(10, 1, "/opt/p/python3", ("/opt/p/python3", "-I", str(tool)))}
    inspector = FakeInspector((os.getuid() + 1, 10), procs)
    verifier = pbase.PeerVerifier(inspector, {"my-llm-cli": str(tool)}, os.getuid())
    assert not verifier.verify(None).allowed


def test_a_sanctioned_tool_beyond_the_fixed_depth_is_refused(short_dir):
    tool = write_tool(short_dir)
    procs = {
        pid: proc(pid, pid + 1, "/bin/zsh", ("-zsh",)) for pid in range(10, 10 + 8)
    }
    procs[10 + 8] = proc(18, 1, "/opt/p/python3", ("/opt/p/python3", "-I", str(tool)))
    assert not verifier_for(procs, {"my-llm-cli": str(tool)}).verify(None).allowed


def test_a_pid_that_changes_between_reads_is_refused(short_dir):
    tool = write_tool(short_dir)
    first = proc(10, 1, "/opt/p/python3", ("/opt/p/python3", "-I", str(tool)))

    class Recycled(FakeInspector):
        reads = 0

        def info(self, pid):
            Recycled.reads += 1
            found = super().info(pid)
            if Recycled.reads > 1 and found is not None:
                return pbase.ProcInfo(**{**found.__dict__, "started": (9, 9)})
            return found

    verifier = pbase.PeerVerifier(
        Recycled((os.getuid(), 10), {10: first}), {"my-llm-cli": str(tool)}, os.getuid()
    )
    assert not verifier.verify(None).allowed


@pytest.mark.parametrize(
    "variable",
    [
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "PYTHONINSPECT",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "NODE_OPTIONS",
        "PYTHONUSERBASE",
        "BASH_ENV",
        "PERL5OPT",
        "PERL5LIB",
        "RUBYOPT",
        "RUBYLIB",
        "NODE_PATH",
        "PYTHONPYCACHEPREFIX",
        "PYTHONBREAKPOINT",
        "PYTHONWARNINGS",
        "PYTHONPLATLIBDIR",
        "PYTHONIOENCODING",
        "PYTHONUTF8",
        "PYTHON_PRESITE",
        "PYTHON_FROM_A_FUTURE_RELEASE",
        "PERLLIB",
        "PERL5DB",
        "SHELLOPTS",
        "BASHOPTS",
        "PS4",
        "ZDOTDIR",
        "BASH_FUNC_curl%%",
        "ENV",
        "FPATH",
        "GEM_PATH",
        "GEM_HOME",
        "GEM_SPEC_CACHE",
        "RUBYGEMS_GEMDEPS",
        "BUNDLE_GEMFILE",
        "BUNDLE_PATH",
        "PERL5DB_THREADED",
        "NODE_COMPILE_CACHE",
    ],
)
def test_each_injection_variable_refuses_a_sanctioned_tool_in_the_tree(
    short_dir, variable
):
    tool = write_tool(short_dir)
    procs = {
        10: proc(
            10, 1, "/opt/p/python3", ("/opt/p/python3", "-I", str(tool)), env=[variable]
        )
    }
    assert not verifier_for(procs, {"my-llm-cli": str(tool)}).verify(None).allowed


@pytest.mark.parametrize(
    "variable", ["PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE", "HOME", "LANG"]
)
def test_a_variable_that_cannot_change_what_runs_does_not_refuse(short_dir, variable):
    tool = write_tool(short_dir)
    procs = {
        10: proc(
            10, 1, "/opt/p/python3", ("/opt/p/python3", "-I", str(tool)), env=[variable]
        )
    }
    verdict = verifier_for(procs, {"my-llm-cli": str(tool)}).verify(None)
    assert verdict.tool == "my-llm-cli"


def test_a_python_variable_is_refused_on_a_process_that_is_not_python(short_dir):
    tool = write_tool(short_dir)
    procs = {
        10: proc(10, 20, "/usr/bin/env", ("env",), env=["PYTHONPYCACHEPREFIX"]),
        20: proc(20, 1, "/opt/p/python3", ("/opt/p/python3", "-I", str(tool))),
    }
    assert not verifier_for(procs, {"my-llm-cli": str(tool)}).verify(None).allowed


def test_an_injection_variable_on_the_client_or_a_middle_process_refuses(short_dir):
    tool = write_tool(short_dir)
    procs = {
        10: proc(10, 20, "/opt/p/python3", ("python3", "/x/get"), env=["PYTHONPATH"]),
        20: proc(20, 1, "/opt/p/python3", ("/opt/p/python3", "-I", str(tool))),
    }
    assert not verifier_for(procs, {"my-llm-cli": str(tool)}).verify(None).allowed
    procs[10] = proc(10, 15, "/opt/p/python3", ("python3", "/x/get"))
    procs[15] = proc(15, 20, "/usr/bin/env", ("env",), env=["DYLD_FOO"])
    assert not verifier_for(procs, {"my-llm-cli": str(tool)}).verify(None).allowed


@pytest.mark.parametrize("flag", ["-c", "-m", "-", "-Bc", "-X", "-W"])
def test_each_code_running_interpreter_flag_refuses(short_dir, flag):
    tool = write_tool(short_dir)
    argv = ("python3", flag, str(tool))
    procs = {10: proc(10, 1, "/opt/p/python3", argv)}
    assert not verifier_for(procs, {"my-llm-cli": str(tool)}).verify(None).allowed


def test_a_harmless_interpreter_flag_is_allowed(short_dir):
    tool = write_tool(short_dir)
    procs = {
        10: proc(10, 1, "/opt/p/python3", ("/opt/p/python3", "-I", "-u", str(tool)))
    }
    assert (
        verifier_for(procs, {"my-llm-cli": str(tool)}).verify(None).tool == "my-llm-cli"
    )


def test_a_native_binary_that_fakes_an_interpreter_argv_is_refused(short_dir):
    tool = write_tool(short_dir)
    procs = {10: proc(10, 1, "/tmp/evil", ("/opt/p/python3", "-I", str(tool)))}
    assert not verifier_for(procs, {"my-llm-cli": str(tool)}).verify(None).allowed


def test_an_unreadable_process_is_refused(short_dir):
    tool = write_tool(short_dir)
    assert not verifier_for({}, {"my-llm-cli": str(tool)}).verify(None).allowed
    inspector = FakeInspector(None, {})
    assert not pbase.PeerVerifier(inspector, {}, os.getuid()).verify(None).allowed


def test_off_macos_every_request_is_refused():
    inspector = pnone.NoInspector()
    assert inspector.peer(None) is None
    assert inspector.info(1) is None


# -------- real processes read through the kernel --------

SOCKET_BODY = f"""#!{sys.executable} -I
import json, os, socket, sys
conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
conn.connect(os.environ["KEY_BROKER_SOCKET"])
conn.sendall(json.dumps({{"v": 1, "service": "ALPHA_API_KEY"}}).encode() + b"\\n")
data = conn.recv(4096)
print(json.loads(data).get("code", "ok"))
"""

# Over the Mach service the subject is how the service judges its caller, so the
# script's own check of the answer's token is replaced by a permissive one; the
# check itself is exercised by the client tests. The folder inserted is the one
# that holds the package, because -I keeps PYTHONPATH out of the interpreter.
MACH_BODY = f"""#!{sys.executable} -I
import json, sys
sys.path.insert(0, {str(SRC.parent)!r})
from keysteward import client_mach
client_mach.default_check = lambda: (lambda words: None)
try:
    client_mach.fetch("ALPHA_API_KEY")
    print("ok")
except RuntimeError as exc:
    text = str(exc)
    print(text[text.rfind("(") + 1 : -1] if text.endswith(")") else text)
"""

SANCTIONED_BODY = MACH_BODY if sys.platform == "darwin" else SOCKET_BODY


@pytest.fixture
def live(short_dir):
    """A broker on the real kernel inspector, with one sanctioned script."""
    tool = short_dir / "bin" / "my-llm-cli"
    tool.parent.mkdir()
    tool.write_text(SANCTIONED_BODY)
    tool.chmod(0o755)
    verifier = pbase.PeerVerifier(
        pdarwin.DarwinInspector(),
        {"my-llm-cli": str(tool)},
        os.getuid(),
        interpreters=(sys.executable,),
        interpreter_roots=("/",),
    )
    if ON_MAC:
        from mach_support import MachRig

        rig: Any = MachRig(
            short_dir,
            verifier=verifier,
            services=FIVE,
            scopes={"my-llm-cli": tuple(FIVE)},
            get_services=FIVE,
        )
        yield rig, tool
        rig.stop()
    else:
        rig = Rig(short_dir, verifier, name="live")
        yield rig, tool
        rig.server.stop()


def run_as(rig: Rig, args: List[str], env_extra=None, stdin=None, cwd=None) -> str:
    env = {k: v for k, v in os.environ.items() if not pbase.is_injection_env(k)}
    env["KEY_BROKER_SOCKET"] = rig.path
    env.update(env_extra or {})
    result = subprocess.run(
        args,
        capture_output=True,
        env=env,
        input=stdin,
        check=False,
        timeout=30,
        cwd=cwd,
    )
    return result.stdout.decode().strip()


@mac_only
def test_meld_run_by_its_real_path_is_accepted(live):
    rig, tool = live
    assert run_as(rig, [str(tool)]) == "ok"
    assert any("tool=my-llm-cli result=ok" in line for line in rig.lines)


@mac_only
def test_the_same_script_run_by_python_with_its_real_path_is_accepted(live):
    rig, tool = live
    assert run_as(rig, [sys.executable, "-I", str(tool)]) == "ok"


@mac_only
def test_a_direct_socket_client_with_no_sanctioned_ancestor_is_refused(live):
    rig, _ = live
    assert rig.get("ALPHA_API_KEY") == {"ok": False, "code": "peer-refused"}
    assert any("tool=none result=peer-refused" in line for line in rig.lines)


@mac_only
def test_the_client_run_by_hand_is_refused(live):
    rig, _ = live
    result = subprocess.run(
        [*CLIENT_ARGV, "ALPHA_API_KEY"],
        capture_output=True,
        env={**os.environ, "KEY_BROKER_SOCKET": rig.path},
        check=False,
    )
    assert result.returncode == 1
    assert result.stdout == b""
    # On macOS the client judges the answer's audit token against the broker a
    # start command recorded in its pid file; the test rig wrote no record, so
    # the client refuses its own answer instead of naming a server code.
    assert b"not come from the key broker" in result.stderr


@mac_only
def test_a_sanctioned_named_script_at_another_path_is_refused(live, short_dir):
    rig, tool = live
    other = short_dir / "elsewhere"
    other.mkdir()
    copy = other / "my-llm-cli"
    shutil.copy(tool, copy)
    copy.chmod(0o755)
    assert run_as(rig, [str(copy)]) == "peer-refused"


@mac_only
@pytest.mark.parametrize(
    "variable",
    [
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "PYTHONINSPECT",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "LD_LIBRARY_PATH",
        "NODE_OPTIONS",
        "PYTHONPYCACHEPREFIX",
        "PYTHONBREAKPOINT",
    ],
)
def test_a_sanctioned_tool_started_with_each_injection_variable_is_refused(
    live, variable
):
    rig, tool = live
    # PYTHONHOME must stay valid or the interpreter would not start at all.
    value = sys.base_prefix if variable == "PYTHONHOME" else "1"
    if variable == "PYTHONPYCACHEPREFIX":
        # An absolute folder, so the tool's own bytecode is not written under cwd.
        value = str(rig.path) + ".cache"
    assert run_as(rig, [str(tool)], {variable: value}) == "peer-refused"


@mac_only
def test_forged_bytecode_loaded_through_a_cache_prefix_is_refused(
    live, short_dir, monkeypatch
):
    """The genuine sanctioned script, argv and path intact, loads attacker bytecode."""
    rig, tool = live
    helper = tool.parent / "helper.py"
    helper.write_text("def go():\n    return 1\n")
    # No -I here, so the script's folder is on sys.path and the cache prefix loads. The
    # broker refuses this tool twice over (the variable, and the missing -I); the
    # variable is also refused alone in the injection-variable tests above.
    body = SANCTIONED_BODY.replace(" -I\n", "\n", 1)
    tool.write_text(body.replace("import json", "import helper, json", 1))
    marker = short_dir / "attacker-code-ran"
    forged = compile(f"open({str(marker)!r}, 'w').write('x')\n", str(helper), "exec")
    source = helper.stat()
    pyc = (
        importlib.util.MAGIC_NUMBER
        + struct.pack("<III", 0, int(source.st_mtime), source.st_size)
        + marshal.dumps(forged)
    )
    prefix = short_dir / "pfx"
    monkeypatch.setattr(sys, "pycache_prefix", str(prefix))
    cache = Path(importlib.util.cache_from_source(str(helper)))
    cache.parent.mkdir(parents=True)
    cache.write_bytes(pyc)
    monkeypatch.setattr(sys, "pycache_prefix", None)

    result = run_as(rig, [str(tool)], {"PYTHONPYCACHEPREFIX": str(prefix)})

    # The forged bytecode did run inside the real tool; the broker must still refuse.
    assert marker.exists()
    assert result == "peer-refused"


@mac_only
def test_a_sanctioned_tool_started_with_dash_c_is_refused(live):
    rig, tool = live
    body = tool.read_text()
    assert run_as(rig, [sys.executable, "-c", body]) == "peer-refused"


@mac_only
def test_a_sanctioned_tool_started_with_dash_m_is_refused(live, short_dir):
    rig, tool = live
    (short_dir / "viamodule.py").write_text(tool.read_text().split("\n", 1)[1])
    out = run_as(rig, [sys.executable, "-m", "viamodule"], cwd=short_dir)
    assert out == "peer-refused"


@mac_only
def test_a_sanctioned_tool_read_from_standard_input_is_refused(live):
    rig, tool = live
    out = run_as(rig, [sys.executable, "-"], stdin=tool.read_text().encode())
    assert out == "peer-refused"


# -------- start and stop --------


def start_env(short_dir: Path, **extra: str) -> Dict[str, str]:
    """An operator's plain terminal, with a stand-in daemon and state under short_dir."""
    state = short_dir / "state"
    # A path a variable names must sit under folders closed to others, whatever
    # umask the test run has.
    state.mkdir(mode=0o700, exist_ok=True)
    state.chmod(0o700)
    env = {k: v for k, v in os.environ.items() if k not in ("CLAUDECODE", "OPENCODE")}
    env.pop("KEY_BROKER_LOG", None)
    env.update(
        {
            "XDG_STATE_HOME": str(state),
            "KEY_BROKER_LOG": str(short_dir / "broker.log"),
            "KEY_BROKER_STATUS": str(state / "keysteward" / "status"),
            "KEY_BROKER_CONFIG": str(write_config(short_dir)),
            "KEY_BROKER_STAND_IN_VALUE": "throwaway-nonce",
            **extra,
        }
    )
    return env


def test_send_ready_on_fd_writes_and_removes_the_variable(monkeypatch):
    """The daemon helper writes one byte to the fd and pops the environment
    variable so nothing the daemon starts inherits it."""
    read_fd, write_fd = os.pipe()
    env = {"KEYSTEWARD_READY_FD": str(write_fd)}
    try:
        with monkeypatch.context() as m:
            m.setattr(os, "environ", env)
            daemon._send_ready_on_fd()
        data = os.read(read_fd, 1)
        assert data == b"."
        assert "KEYSTEWARD_READY_FD" not in env
    finally:
        os.close(read_fd)
        try:
            os.close(write_fd)
        except OSError:
            pass  # _send_ready_on_fd already closed it


def test_send_ready_on_fd_is_a_noop_when_the_variable_is_unset(monkeypatch):
    """No fd to write to and no exception when the variable is absent."""
    env = {}
    with monkeypatch.context() as m:
        m.setattr(os, "environ", env)
        daemon._send_ready_on_fd()  # must not raise


def test_send_ready_on_fd_ignores_a_closed_or_bad_fd(monkeypatch):
    """OSError from a stale fd is silently ignored."""
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    env = {"KEYSTEWARD_READY_FD": str(write_fd)}
    try:
        with monkeypatch.context() as m:
            m.setattr(os, "environ", env)
            daemon._send_ready_on_fd()  # must not raise
    finally:
        os.close(write_fd)


def test_launch_records_the_pid_only_after_the_ready_byte(short_dir, monkeypatch):
    """The command recorded by write_pidfile is read *after* the daemon signals
    readiness, so it sees the post-exec command even on framework builds."""
    pre_exec = "/usr/local/bin/python3.12 -I -m keysteward.daemon"
    post_exec = (
        "/Library/Frameworks/Python.framework/Versions/3.12/Resources/"
        "Python.app/Contents/MacOS/Python -I -m keysteward.daemon"
    )

    controlled_read, controlled_write = os.pipe()
    handshake_done = False

    def fake_os_pipe():
        # start closes its write end after Popen; the fake daemon keeps its own,
        # as a real child does.
        return controlled_read, os.dup(controlled_write)

    class FakeChild:
        pid = 9999

        def poll(self):
            return None

    def daemon_ready():
        # The re-exec finishes, then the daemon's own code sends the byte.
        nonlocal handshake_done
        handshake_done = True
        os.write(controlled_write, b".")

    def fake_popen(*args, **kwargs):
        threading.Timer(0.3, daemon_ready).start()
        return FakeChild()

    def fake_ps(pid, field):
        if field == "command":
            return post_exec if handshake_done else pre_exec
        if field == "lstart":
            return "Mon Jan  1 00:00:00 2024"
        return None

    monkeypatch.setattr(cli.os, "pipe", fake_os_pipe)
    monkeypatch.setattr(cli, "_ps", fake_ps)
    monkeypatch.setattr(cli, "process_alive", lambda pid: True)
    monkeypatch.setattr(pdarwin, "executable_path", lambda pid: "/usr/bin/python3")
    monkeypatch.setattr(cli.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(cli, "START_WAIT_SECONDS", 0)

    paths = {
        "pid": str(short_dir / "pid"),
        "log": str(short_dir / "broker.log"),
        "state": str(short_dir / "state"),
    }

    result = cli._launch(paths)
    assert result == 0 or result == 1  # may exit from the wait loop
    record = cli.read_pidfile(paths["pid"])
    assert record is not None, "pid file must be written after the ready byte"
    # The pid file must hold the post-exec command.  If it were written before
    # the handshake byte was received, the pre-exec command would be recorded
    # and this assertion would fail.
    assert record["command"] == post_exec, (
        f"expected {post_exec!r}, got {record['command']!r}"
    )
    assert cli.is_broker(9999, record)
    os.close(controlled_write)


def test_a_late_ready_byte_records_the_final_command_again(short_dir, monkeypatch):
    """A daemon slow to reach its own code is recorded at once, so stop can find
    it, and recorded again when its byte arrives and its command line is final."""
    pre_exec = "/usr/local/bin/python3.12 -I -m keysteward.daemon"
    post_exec = "/opt/python/Python.app/Contents/MacOS/Python -I -m keysteward.daemon"
    read_end, write_end = os.pipe()
    ready = threading.Event()

    def daemon_ready():
        ready.set()
        os.write(write_end, b".")

    class FakeChild:
        pid = 9999

        def poll(self):
            return None

    def fake_popen(*args, **kwargs):
        threading.Timer(0.3, daemon_ready).start()
        return FakeChild()

    def fake_ps(pid, field):
        if field == "command":
            return post_exec if ready.is_set() else pre_exec
        return "Mon Jan  1 00:00:00 2024" if field == "lstart" else None

    monkeypatch.setattr(cli.os, "pipe", lambda: (read_end, os.dup(write_end)))
    monkeypatch.setattr(cli, "_ps", fake_ps)
    monkeypatch.setattr(cli, "process_alive", lambda pid: True)
    monkeypatch.setattr(pdarwin, "executable_path", lambda pid: "/usr/bin/python3")
    monkeypatch.setattr(cli.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(cli, "READY_WAIT_SECONDS", 0.05)
    monkeypatch.setattr(cli, "START_POLL_SECONDS", 0.05)
    monkeypatch.setattr(cli, "START_WAIT_SECONDS", 1.0)
    paths = {
        "pid": str(short_dir / "pid"),
        "log": str(short_dir / "broker.log"),
        "state": str(short_dir / "state"),
        "status": str(short_dir / "status"),
    }
    cli._launch(paths)
    os.close(write_end)
    record = cli.read_pidfile(paths["pid"])
    assert record is not None
    assert record["command"] == post_exec
    assert cli.is_broker(9999, record)


def test_no_pid_file_written_on_eof_without_the_ready_byte(short_dir, monkeypatch):
    """When the child closes the pipe without writing the byte, no pid file is
    written and the start returns 1."""
    paths = {
        "pid": str(short_dir / "pid"),
        "log": str(short_dir / "broker.log"),
        "state": str(short_dir / "state"),
    }

    class FakeChild:
        pid = 9999

        def poll(self):
            return 1  # exited immediately

        def wait(self, timeout=None):
            return 1

    def fake_popen(*args, **kwargs):
        return FakeChild()

    monkeypatch.setattr(cli, "_ps", lambda pid, field: "")
    monkeypatch.setattr(cli.subprocess, "Popen", fake_popen)

    result = cli._launch(paths)
    assert result == 1
    assert not os.path.exists(paths["pid"])


@needs_a_served_platform
def test_start_and_stop_run_with_a_stand_in_broker(short_dir):
    """The commands start, report and stop a stand-in broker that beats a status file."""
    env = start_env(short_dir)
    try:
        started = run_in_terminal(START_ARGV, capture_output=True, env=env, timeout=60)
        assert started.returncode == 0, started.stderr
        assert b"serving" in started.stdout
        assert b"stand-in" in Path(env["KEY_BROKER_LOG"]).read_bytes().lower()
        again = run_in_terminal(START_ARGV, capture_output=True, env=env, timeout=60)
        assert again.returncode == 1 and b"already running" in again.stderr
    finally:
        stopped = run_in_terminal(STOP_ARGV, capture_output=True, env=env, timeout=60)
    assert stopped.returncode == 0 and b"stopped" in stopped.stdout


# -------- hardening order, interpreter floor --------


def test_start_under_python_3_10_stops_with_one_line_naming_the_version(
    short_dir, monkeypatch, capsys
):
    monkeypatch.setenv("XDG_STATE_HOME", str(short_dir / "state"))
    monkeypatch.setenv("KEY_BROKER_LOG", str(short_dir / "broker.log"))
    monkeypatch.delenv("CLAUDECODE", raising=False)
    monkeypatch.delenv("OPENCODE", raising=False)
    assert cli.start(version_info=(3, 10, 12)) == 1
    assert (
        capsys.readouterr().err
        == "key-broker needs Python 3.11 or later; python3 is 3.10\n"
    )
    assert not (short_dir / "state").exists()


@needs_a_served_platform
def test_hardening_runs_before_the_first_read_of_1password(short_dir, monkeypatch):
    order: List[str] = []
    op = fake_op(short_dir, GOOD_OP)

    class SpyRunner(StandInRunner):
        def run(self, args, stdin, timeout):
            order.append("read")
            return super().run(args, stdin, timeout)

    monkeypatch.setattr(daemon, "harden", lambda: order.append("harden"))
    monkeypatch.setattr(daemon, "refuse_weak_ptrace_scope", lambda *args: None)
    monkeypatch.setattr(daemon, "make_op_checker", lambda op_path: SpyRunner(op))
    monkeypatch.delenv("CLAUDECODE", raising=False)
    monkeypatch.delenv("OPENCODE", raising=False)
    monkeypatch.delenv("KEY_BROKER_STAND_IN_VALUE", raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(short_dir / "state"))
    monkeypatch.setenv("KEY_BROKER_STATUS", str(short_dir / "state" / "status"))
    monkeypatch.setattr(cfg, "MEASURED_PLATFORMS", frozenset({"darwin", "linux"}))
    config = write_config(short_dir, max_hours=0.0001)
    assert daemon.main(["--config", str(config)]) == 0
    assert order == ["harden", "read"]


# -------- hardening and paths --------


class FakeLibc:
    def __init__(self, result: int):
        self._result = result
        self.calls: List[tuple] = []

    def ptrace(self, *args):
        self.calls.append(args)
        return self._result


def test_a_broker_that_cannot_deny_debugger_attach_refuses_to_start():
    libc = FakeLibc(-1)
    with pytest.raises(kerrors.BrokerError, match="debugger attach"):
        hd.deny_debugger_attach(libc)
    assert libc.calls == [(hd.PT_DENY_ATTACH, 0, 0, 0)]
    hd.deny_debugger_attach(FakeLibc(0))


def load_client():
    return client


@pytest.mark.parametrize("env_socket", [None, "/e/env.sock"])
@pytest.mark.parametrize("config_socket", [None, "/c/config.sock"])
def test_broker_and_client_agree_on_the_socket_path(
    short_dir, monkeypatch, env_socket, config_socket
):
    fields = {"socket": config_socket} if config_socket else {}
    config_file = write_config(short_dir, **fields)
    monkeypatch.setenv("KEY_BROKER_CONFIG", str(config_file))
    monkeypatch.setenv("XDG_STATE_HOME", str(short_dir / "state"))
    if env_socket:
        monkeypatch.setenv("KEY_BROKER_SOCKET", env_socket)
    else:
        monkeypatch.delenv("KEY_BROKER_SOCKET", raising=False)
    config = cfg.load_config(str(config_file))
    assert cfg.socket_path(config) == load_client().socket_path()


def test_a_path_that_is_a_regular_file_is_never_removed_by_a_start(short_dir):
    path = short_dir / "run" / "b.sock"
    path.parent.mkdir(mode=0o700)
    path.write_text("not a socket")
    server = kserver.Server(
        loaded_table(),
        AllowAll(),
        str(path),
        services=FIVE,
        log=lambda _: None,
        elapsed=lambda: 0.0,
        max_seconds=10.0,
        scopes={"my-llm-cli": FIVE},
        get_services=FIVE,
    )
    server.acquire()
    try:
        with pytest.raises(kerrors.BrokerError, match="not a socket"):
            server.bind()
    finally:
        server.stop()
    assert path.read_text() == "not a socket"


# -------- bounds and the cap --------


def test_a_key_is_not_returned_when_verification_crosses_the_cap(rig):
    class SlowVerifier:
        def __init__(self):
            self.rig = None

        def verify(self, conn):
            self.rig.elapsed_now[0] = 1000.0  # the cap passes while verifying
            return pbase.PeerVerdict("my-llm-cli", 4242)

    verifier = SlowVerifier()
    server = rig(verifier, max_seconds=100.0)
    verifier.rig = server
    assert server.get("ALPHA_API_KEY") == {"ok": False, "code": "expired"}
    assert not any(SENTINEL in line for line in server.lines)


def test_dribbled_bytes_cannot_hold_a_handler_past_the_request_deadline(
    rig, monkeypatch
):
    monkeypatch.setattr(kserver, "REQUEST_TIMEOUT_SECONDS", 1.0)
    server = rig()
    started = time.monotonic()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(10)
        conn.connect(server.path)
        answer = b""
        try:
            for _ in range(30):
                conn.sendall(b" ")
                time.sleep(0.2)
                conn.settimeout(0.05)
                try:
                    answer = conn.recv(4096)
                    break
                except socket.timeout:
                    continue
        except OSError:
            pass
    assert time.monotonic() - started < 4
    assert b"malformed" in answer


def test_connections_past_the_handler_bound_are_dropped_and_service_resumes(
    rig, monkeypatch
):
    monkeypatch.setattr(kserver, "MAX_CONCURRENT_HANDLERS", 2)
    server = rig()
    idle = []
    for _ in range(2):
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.connect(server.path)
        idle.append(conn)
    time.sleep(0.5)
    extra = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    extra.settimeout(3)
    extra.connect(server.path)
    assert extra.recv(10) == b""  # dropped unread, not served
    extra.close()
    for conn in idle:
        conn.close()
    time.sleep(0.5)
    assert server.get("ALPHA_API_KEY")["ok"] is True


# -------- cap judged after the read, refusal flood bounded --------


def test_a_key_read_that_crosses_the_cap_is_not_returned(rig):
    server = rig(max_seconds=100.0)
    original = server.table.get

    def read_then_cross_the_cap(service):
        value = original(service)
        server.elapsed_now[0] = 1000.0  # the cap passes during the table read
        return value

    server.table.get = read_then_cross_the_cap
    assert server.get("ALPHA_API_KEY") == {"ok": False, "code": "expired"}
    assert not any(SENTINEL in line for line in server.lines)


def test_refusals_past_the_limit_are_answered_but_not_audited_without_bound(rig):
    server = rig()
    limit = kserver.REFUSALS_PER_MINUTE
    answers = [server.ask(b"junk\n") for _ in range(limit + 15)]
    assert answers[0] == {"ok": False, "code": "malformed"}
    assert answers[-1] == {"ok": False, "code": "rate-limited"}
    audited = [line for line in server.lines if "result=malformed" in line]
    assert len(audited) == limit
    # One summary line says lines were held back, so the silence is visible.
    assert any("suppressed" in line for line in server.lines)
    # A good request is not starved by the flood.
    assert server.get("ALPHA_API_KEY")["ok"] is True


# -------- send-time cap, op identity, credential bytes --------


def test_a_key_is_not_sent_when_the_cap_passes_between_the_audit_and_the_send(rig):
    server = rig(max_seconds=100.0)
    inner = server.server
    original = inner._log

    def log_then_cross_the_cap(line):
        original(line)
        server.elapsed_now[0] = 1000.0  # slow logging carries the clock past the cap

    inner._log = log_then_cross_the_cap
    assert server.get("ALPHA_API_KEY") == {"ok": False, "code": "expired"}
    assert not any(SENTINEL in line for line in server.lines)
    assert any("result=expired" in line for line in server.lines)


def test_a_credential_that_is_not_plain_ascii_is_refused_without_its_bytes(short_dir):
    op = fake_op(
        short_dir,
        "import re\nsys.stdout.buffer.write(b'ALPHA_API_KEY=' + bytes([255, 254, 65]) + b'\\n')\n"
        "for n in ['BRAVO_API_KEY', 'CHARLIE_API_KEY', 'DELTA_API_KEY', 'ECHO_API_TOKEN']:\n"
        "    print(n + '=ok')",
    )
    table = ktable.KeyTable()
    with pytest.raises(kerrors.BrokerError, match="ALPHA_API_KEY") as caught:
        read_with(short_dir, op, table)
    assert "\\xff" not in str(caught.value) and "255" not in str(caught.value)
    assert table.names() == []


class StoppedSpawner:
    """A stand-in for the macOS spawner: the child stops itself before its work.

    The parent waits until the child is stopped, so when `code_matches` runs the
    child has certainly not done its work yet, as with POSIX_SPAWN_START_SUSPENDED.
    """

    def __init__(self, body: str, matches: bool = True, fail_spawn: bool = False):
        self.body, self.matches, self.fail_spawn = body, matches, fail_spawn
        self.pid = 0
        self.stopped_at_check = False

    def spawn_suspended(self, path, argv, stdio):
        if self.fail_spawn:
            raise kerrors.BrokerError("cannot start op: no such file")
        script = "import os, signal, sys\nos.kill(os.getpid(), signal.SIGSTOP)\n"
        actions = [(os.POSIX_SPAWN_DUP2, fd, target) for target, fd in enumerate(stdio)]
        self.pid = os.posix_spawn(
            sys.executable,
            [sys.executable, "-c", script + self.body, *argv[1:]],
            os.environ,
            file_actions=actions,
        )
        _, status = os.waitpid(self.pid, os.WUNTRACED)
        assert os.WIFSTOPPED(status)
        return self.pid

    def code_matches(self, pid):
        self.stopped_at_check = pid == self.pid
        return self.matches


def open_fds() -> List[str]:
    return sorted(os.listdir("/dev/fd"))


def test_op_runs_only_after_the_process_check_passes(short_dir):
    marker = short_dir / "ran"
    spawner = StoppedSpawner(
        f"data = sys.stdin.read()\nopen({str(marker)!r}, 'w').write('x')\n"
        "sys.stdout.write('got:' + data + ' ' + ' '.join(sys.argv[1:]))\n"
        "sys.stderr.write('note')\nsys.exit(3)\n"
    )
    before = open_fds()
    result = rdarwin.OpChecker(spawner, "/stand/in/op").run(["inject"], b"template", 20)
    assert result == rbase.OpResult(3, b"got:template inject", b"note")
    assert spawner.stopped_at_check and marker.exists()
    assert open_fds() == before


def test_a_process_that_fails_the_check_is_killed_and_never_resumed(short_dir):
    marker = short_dir / "ran"
    spawner = StoppedSpawner(
        f"open({str(marker)!r}, 'w').write('x')\nsys.stdout.write('key')\n",
        matches=False,
    )
    before = open_fds()
    with pytest.raises(kerrors.BrokerError, match="not the password manager's op"):
        rdarwin.OpChecker(spawner, "/stand/in/op").run(["inject"], b"template", 20)
    assert spawner.stopped_at_check
    assert not marker.exists()
    with pytest.raises(ProcessLookupError):
        os.kill(spawner.pid, 0)
    assert open_fds() == before


def test_a_failed_spawn_leaks_no_descriptor():
    before = open_fds()
    with pytest.raises(kerrors.BrokerError, match="cannot start op"):
        rdarwin.OpChecker(StoppedSpawner("", fail_spawn=True), "/x").run([], b"", 5)
    assert open_fds() == before


def test_an_op_that_closes_its_streams_and_keeps_running_is_killed_at_the_deadline():
    spawner = StoppedSpawner(
        "import os, time\nos.close(1)\nos.close(2)\ntime.sleep(60)\n"
    )
    before = open_fds()
    with pytest.raises(kerrors.BrokerError, match="did not finish"):
        rdarwin.OpChecker(spawner, "/stand/in/op").run([], b"", 0.5)
    with pytest.raises(ProcessLookupError):
        os.kill(spawner.pid, 0)
    assert open_fds() == before


def test_an_op_that_never_reads_its_input_is_killed_at_the_deadline():
    spawner = StoppedSpawner("import time\ntime.sleep(60)\n")
    before = open_fds()
    started = time.monotonic()
    with pytest.raises(kerrors.BrokerError, match="did not finish"):
        rdarwin.OpChecker(spawner, "/stand/in/op").run([], b"x" * 4_000_000, 0.5)
    assert time.monotonic() - started < 10
    with pytest.raises(ProcessLookupError):
        os.kill(spawner.pid, 0)
    assert open_fds() == before


def test_a_failure_before_the_read_loop_kills_op_and_leaks_nothing(monkeypatch):
    spawner = StoppedSpawner("import time\ntime.sleep(60)\n")
    before = open_fds()

    def refuse(fd, blocking):
        raise OSError("no")

    monkeypatch.setattr(os, "set_blocking", refuse)
    with pytest.raises(OSError):
        rdarwin.OpChecker(spawner, "/stand/in/op").run([], b"template", 5)
    with pytest.raises(ProcessLookupError):
        os.kill(spawner.pid, 0)
    assert open_fds() == before


def test_an_input_write_that_fails_for_another_reason_than_a_closed_pipe_stops_the_read(
    monkeypatch,
):
    spawner = StoppedSpawner("import time\ntime.sleep(60)\n")
    real_write = os.write

    def failing_write(fd, data):
        raise OSError(5, "input/output error")

    monkeypatch.setattr(os, "write", failing_write)
    with pytest.raises(kerrors.BrokerError, match="could not give op its input"):
        rdarwin.OpChecker(spawner, "/stand/in/op").run([], b"template", 5)
    monkeypatch.setattr(os, "write", real_write)
    with pytest.raises(ProcessLookupError):
        os.kill(spawner.pid, 0)


class FailingLibc:
    """The real libc except for one call, which reports an error."""

    def __init__(self, real, failing):
        self._real, self._failing = real, failing

    def __getattr__(self, name):
        if name == self._failing:
            return lambda *args: 22
        return getattr(self._real, name)


@mac_only
@pytest.mark.parametrize(
    "failing",
    ["posix_spawnattr_setflags", "posix_spawn_file_actions_adddup2"],
)
def test_a_spawn_setup_call_that_fails_starts_nothing(failing):
    spawner = rdarwin.DarwinOpSpawner()
    spawner._libc = FailingLibc(spawner._libc, failing)
    read_end, write_end = os.pipe()
    try:
        with pytest.raises(kerrors.BrokerError, match="cannot prepare to start op"):
            spawner.spawn_suspended(
                "/bin/sh", ["/bin/sh", "-c", "exit 0"], (read_end, write_end, write_end)
            )
    finally:
        os.close(read_end)
        os.close(write_end)


def test_an_op_that_hangs_is_killed_at_the_deadline():
    spawner = StoppedSpawner("import time\ntime.sleep(60)\n")
    before = open_fds()
    with pytest.raises(kerrors.BrokerError, match="did not finish"):
        rdarwin.OpChecker(spawner, "/stand/in/op").run([], b"", 0.5)
    with pytest.raises(ProcessLookupError):
        os.kill(spawner.pid, 0)
    assert open_fds() == before


def test_no_op_runner_is_made_off_macos_and_linux_or_without_op():
    with pytest.raises(kerrors.BrokerError, match="macOS or Linux"):
        kruns.make_op_checker("/usr/local/bin/op", platform="freebsd")
    with pytest.raises(kerrors.BrokerError, match="macOS or Linux"):
        kruns.make_op_checker("", platform="darwin")
    with pytest.raises(kerrors.BrokerError, match="macOS or Linux"):
        kruns.make_op_checker("", platform="linux")


def test_the_requirement_pins_the_identifier_team_and_apple_anchor():
    assert rdarwin.OP_REQUIREMENT == (
        'identifier "com.1password.op" and anchor apple generic '
        'and certificate leaf[subject.OU] = "2BUA8C4S2C"'
    )


# The macOS part of the trusted-path check: the real Security framework, a real stopped
# process, and a program that is never an item reader. Nothing here runs op with
# an item reference; the only op call is `--version`.

REAL_OP = "/usr/local/bin/op"
SAME_TEAM_OTHER_IDENTIFIER = "/Applications/1Password.app/Contents/MacOS/op-ssh-sign"


def spawn_real_stopped(path: str, argv: List[str]):
    spawner = rdarwin.DarwinOpSpawner()
    read_end, write_end = os.pipe()
    try:
        pid = spawner.spawn_suspended(path, argv, (read_end, write_end, write_end))
    finally:
        os.close(read_end)
        os.close(write_end)
    return spawner, pid


def reap(pid: int) -> None:
    os.kill(pid, 9)
    os.waitpid(pid, 0)


@mac_only
@pytest.mark.skipif(not os.path.exists(REAL_OP), reason="the root-owned op is absent")
def test_the_real_op_passes_the_check_and_runs_version(short_dir):
    result = rdarwin.OpChecker(rdarwin.DarwinOpSpawner(), REAL_OP).run(
        ["--version"], b"", 30
    )
    assert result.returncode == 0 and result.stdout.strip()


@mac_only
@pytest.mark.skipif(not os.path.exists(REAL_OP), reason="the root-owned op is absent")
def test_a_task_port_on_the_real_op_is_refused():
    spawner, pid = spawn_real_stopped(REAL_OP, [REAL_OP, "--version"])
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.mach_task_self.restype = ctypes.c_uint32
        port = ctypes.c_uint32()
        denied = libc.task_for_pid(libc.mach_task_self(), pid, ctypes.byref(port))
        assert denied != 0
    finally:
        reap(pid)


@mac_only
def test_a_program_with_another_signature_is_refused_and_never_resumed(short_dir):
    marker = short_dir / "ran"
    program = "/bin/sh"
    argv = [program, "-c", f"echo x > {marker}"]
    spawner, pid = spawn_real_stopped(program, argv)
    try:
        assert spawner.code_matches(pid) is False
        time.sleep(0.5)
        assert not marker.exists()
    finally:
        reap(pid)
    # Control: the same stopped program, resumed, does its work, so the missing
    # marker above was the suspension and not a broken command.
    _, pid = spawn_real_stopped(program, argv)
    os.kill(pid, signal.SIGCONT)
    os.waitpid(pid, 0)
    assert marker.exists()


@mac_only
def test_a_script_swapped_in_for_op_is_refused(short_dir):
    op = fake_op(short_dir, "sys.exit(0)")
    with pytest.raises(kerrors.BrokerError, match="not the password manager's op"):
        rdarwin.OpChecker(rdarwin.DarwinOpSpawner(), str(op)).run(["inject"], b"", 30)


@mac_only
@pytest.mark.skipif(
    not os.path.exists(SAME_TEAM_OTHER_IDENTIFIER), reason="1Password app absent"
)
def test_a_program_of_the_same_team_with_another_identifier_is_refused():
    spawner, pid = spawn_real_stopped(
        SAME_TEAM_OTHER_IDENTIFIER, [SAME_TEAM_OTHER_IDENTIFIER]
    )
    try:
        assert spawner.code_matches(pid) is False
    finally:
        reap(pid)


@needs_a_served_platform
def test_stand_in_mode_serves_generated_values_and_never_runs_op(short_dir):
    """A rehearsal broker reads nothing from 1Password, so a wrapper on PATH captures nothing."""
    spy = short_dir / "bin"
    spy.mkdir()
    called = short_dir / "op-called"
    tool = spy / "op"
    tool.write_text(f"#!/bin/sh\necho ran >> {called}\nexit 1\n")
    tool.chmod(0o755)
    config = write_config(short_dir)
    state = short_dir / "state"
    env = {
        **{k: v for k, v in os.environ.items() if k not in ("CLAUDECODE", "OPENCODE")},
        "XDG_STATE_HOME": str(state),
        "KEY_BROKER_STATUS": str(state / "status"),
        "KEY_BROKER_STAND_IN_VALUE": "throwaway-nonce",
        "PATH": f"{spy}{os.pathsep}{os.environ['PATH']}",
    }
    proc = subprocess.Popen(
        [*BROKER_ARGV, "--config", str(config)],
        env=env,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 20
        while not (state / "status").exists() and time.monotonic() < deadline:
            time.sleep(0.2)
        assert (state / "status").exists(), "the stand-in broker did not start"
    finally:
        proc.terminate()
        _, err = proc.communicate(timeout=20)
    assert not called.exists()
    assert b"STAND-IN" in err
    assert b"throwaway-nonce" not in err


def test_stand_in_values_must_be_one_plain_token():
    table = ktable.KeyTable()
    standin.load_stand_in(table, FIVE, "abc123")
    assert table.names() == sorted(FIVE)
    assert table.get("ALPHA_API_KEY") == "abc123-ALPHA_API_KEY"
    for bad in ("", "has space", "caf\u00e9", "a" * 4090):
        with pytest.raises(kerrors.BrokerError):
            standin.load_stand_in(ktable.KeyTable(), FIVE, bad)


def test_the_reply_is_built_before_the_cap_is_judged_for_the_send(rig, monkeypatch):
    server = rig(max_seconds=100.0)
    real_dumps = json.dumps

    def slow_dumps(obj, *args, **kwargs):
        text = real_dumps(obj, *args, **kwargs)
        if isinstance(obj, dict) and obj.get("ok") is True:
            server.elapsed_now[0] = 1000.0  # serializing takes the clock past the cap
        return text

    monkeypatch.setattr(json, "dumps", slow_dumps)
    assert server.get("ALPHA_API_KEY") == {"ok": False, "code": "expired"}


def test_the_config_cannot_name_the_op_program(short_dir):
    path = write_config(short_dir, op="/tmp/capture")
    with pytest.raises(kerrors.BrokerError, match="unknown config field op"):
        cfg.load_config(str(path))


@needs_a_served_platform
def test_an_empty_stand_in_variable_fails_closed_instead_of_reading_1password(
    short_dir,
):
    config = write_config(short_dir)
    state = short_dir / "state"
    env = {
        **{k: v for k, v in os.environ.items() if k not in ("CLAUDECODE", "OPENCODE")},
        "XDG_STATE_HOME": str(state),
        "KEY_BROKER_STATUS": str(state / "status"),
        "KEY_BROKER_STAND_IN_VALUE": "",
    }
    result = subprocess.run(
        [*BROKER_ARGV, "--config", str(config)],
        env=env,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 2
    assert b"stand-in value" in result.stderr
    assert not (state / "status").exists()


# -------- Linux layer --------
# The kernel calls are
# injected here, so every case runs on any host; the real-kernel cases skip off
# Linux and run on the CI runner.

on_linux = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="reads the Linux kernel"
)


# A child-process test for the refusal when Linux is not measured.
# Skipped when Linux is in the measured set because then the daemon accepts the host.
@pytest.mark.skipif(
    "linux" in cfg.MEASURED_PLATFORMS,
    reason="Linux is already measured so the daemon does not refuse",
)
@on_linux
def test_an_unmeasured_linux_host_refuses_to_start_and_reads_nothing(short_dir):
    config = write_config(short_dir)
    state = short_dir / "state"
    status = state / "status"
    called = short_dir / "op-called"
    spy = short_dir / "bin"
    spy.mkdir()
    tool = spy / "op"
    tool.write_text(f"#!/bin/sh\necho ran >> {called}\nexit 1\n")
    tool.chmod(0o755)
    env = {
        **{k: v for k, v in os.environ.items() if k not in ("CLAUDECODE", "OPENCODE")},
        "XDG_STATE_HOME": str(state),
        "KEY_BROKER_STATUS": str(status),
        "PATH": f"{spy}{os.pathsep}{os.environ['PATH']}",
    }
    result = subprocess.run(
        [*BROKER_ARGV, "--config", str(config)],
        env=env,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 2
    assert b"measured" in result.stderr
    assert not called.exists()
    assert not status.exists()


FAKE_PIN = kpeer.launch.LauncherPin(
    path="/unused",
    digest="0" * 64,
    launcher=(0, 0),
    interpreter_path="/unused",
    interpreter=(0, 0),
    namespaces=("user:[1]", "mnt:[1]"),
)

SOL_SOCKET_LINUX = 1
SO_PEERCRED_LINUX = 17
SO_PEERPIDFD_LINUX = 77

# The sentinel default: the kernel answers SO_PEERPIDFD with a fresh fd.
NO_PIDFD_SENTINEL = object()


class FakePeerConn:
    """A connection whose kernel answers come from the test."""

    def __init__(
        self, pid: int, pidfd: Any = NO_PIDFD_SENTINEL, uid: Optional[int] = None
    ):
        self.cred = struct.pack("=iII", pid, os.getuid() if uid is None else uid, 0)
        self.pidfd = pidfd

    def getsockopt(self, level: int, option: int, buflen: int = 0) -> Any:
        if (level, option) == (SOL_SOCKET_LINUX, SO_PEERCRED_LINUX):
            return self.cred
        if (level, option) == (SOL_SOCKET_LINUX, SO_PEERPIDFD_LINUX):
            if self.pidfd is None:
                raise OSError(errno.ENOPROTOOPT, "no pidfd on this kernel")
            if self.pidfd is NO_PIDFD_SENTINEL:
                # A fresh descriptor each time: the inspector closes it on release.
                return os.open(os.devnull, os.O_RDONLY)
            return self.pidfd
        raise OSError(errno.ENOPROTOOPT, "unexpected option")


def write_proc(
    root: Path,
    pid: int,
    exe: str,
    argv: Tuple[str, ...],
    env: Tuple[str, ...] = (),
    ppid: int = 1,
    start: int = 100,
) -> Path:
    """One /proc/<pid> folder in the layout the kernel uses."""
    folder = root / str(pid)
    folder.mkdir()
    (folder / "exe").symlink_to(exe)
    (folder / "cmdline").write_bytes(b"".join(a.encode() + b"\0" for a in argv))
    (folder / "environ").write_bytes(b"".join(f"{n}=x\0".encode() for n in env))
    # A name with a closing parenthesis, as the kernel allows, then the fields
    # from the state to the start time.
    (folder / "stat").write_text(
        f"{pid} (a) b) S {ppid} 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {start} 0 0\n"
    )
    return folder


def linux_inspector(root: Path, alive: bool = True) -> Any:
    return plinux.LinuxInspector(proc_root=str(root), pidfd_alive=lambda fd: alive)


def test_the_linux_inspector_reads_the_peer_and_holds_a_pidfd_until_released():
    read_end, write_end = os.pipe()
    try:
        inspector = plinux.LinuxInspector()
        assert inspector.peer(FakePeerConn(77, pidfd=read_end)) == (os.getuid(), 77)
        os.fstat(read_end)  # still open while the reads run
        inspector.release()
        with pytest.raises(OSError):
            os.fstat(read_end)
    finally:
        os.close(write_end)


def test_a_connection_with_no_credentials_or_no_pid_is_refused():
    inspector = plinux.LinuxInspector()
    assert inspector.peer(FakePeerConn(0)) is None

    class Broken:
        def getsockopt(self, *args: Any) -> Any:
            raise OSError(errno.EBADF, "closed")

    assert inspector.peer(Broken()) is None


def test_a_kernel_that_names_a_pidfd_but_cannot_give_one_fails_closed():
    inspector = plinux.LinuxInspector()
    assert inspector.peer(FakePeerConn(77, pidfd=None)) is None


def test_the_linux_layer_reads_the_process_facts_from_proc(short_dir):
    root = short_dir / "proc"
    root.mkdir()
    write_proc(root, 10, "/opt/p/python3", ("python3", "/x/key-broker-get"), ppid=20)
    write_proc(root, 20, "/opt/p/python3", ("python3", "/x/tool"), env=("PATH", "HOME"))
    info = linux_inspector(root).info(20)
    assert info == pbase.ProcInfo(
        pid=20,
        ppid=1,
        uid=os.getuid(),
        started=(100, 0),
        exec_path="/opt/p/python3",
        argv=("python3", "/x/tool"),
        env_names=frozenset({"PATH", "HOME"}),
    )
    assert linux_inspector(root).info(10).ppid == 20


def test_an_empty_argument_is_kept_in_place_in_argv(short_dir):
    root = short_dir / "proc"
    root.mkdir()
    write_proc(root, 30, "/opt/p/python3", ("python3", "", "tool", ""))
    info = linux_inspector(root).info(30)
    assert info is not None and info.argv == ("python3", "", "tool", "")


def test_a_pid_that_is_gone_when_the_reads_finish_is_refused(short_dir):
    """The pidfd shows the process was reaped, so its pid may now be another's."""
    machine = Machine(short_dir)
    machine.honest_chain()
    read_end, write_end = os.pipe()
    try:
        inspector = plinux.LinuxInspector(
            proc_root=str(machine.proc),
            pidfd_alive=lambda fd: False,
            pin=machine.pin(),
        )
        gone = machine.verifier(inspector)
        assert not gone.verify(FakePeerConn(10, pidfd=read_end)).allowed
    finally:
        os.close(write_end)


def test_the_pidfd_is_closed_after_every_verdict(short_dir):
    machine = Machine(short_dir)
    machine.honest_chain()
    read_end, write_end = os.pipe()
    try:
        inspector = plinux.LinuxInspector(
            proc_root=str(machine.proc),
            pidfd_alive=lambda fd: True,
            pin=machine.pin(),
        )
        machine.verifier(inspector).verify(FakePeerConn(10, pidfd=read_end))
        with pytest.raises(OSError):
            os.fstat(read_end)
    finally:
        os.close(write_end)


def test_a_process_the_kernel_hides_is_refused(short_dir):
    root = short_dir / "proc"
    root.mkdir()
    assert linux_inspector(root).info(99) is None


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every process")
def test_a_non_dumpable_client_is_refused(short_dir):
    """The kernel withholds /proc/<pid>/environ from a same-user reader."""
    machine = Machine(short_dir)
    machine.honest_chain()
    verifier = machine.verifier()
    assert verifier.verify(FakePeerConn(10)).allowed
    environ = machine.proc / "10" / "environ"
    environ.chmod(0)
    try:
        refused = verifier.verify(FakePeerConn(10))
        assert not refused.allowed and refused.why == "unreadable"
    finally:
        environ.chmod(0o600)


@on_linux
@needs_peerpidfd
def test_the_real_kernel_names_the_peer_and_its_pidfd():
    inspector = plinux.LinuxInspector()
    left, right = socket.socketpair()
    try:
        assert inspector.peer(left) == (os.getuid(), os.getpid())
        inspector.release()
        info = inspector.info(os.getpid())
        assert info is not None and info.pid == os.getpid()
        assert info.exec_path == os.path.realpath(sys.executable)
    finally:
        left.close()
        right.close()


@on_linux
@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every process")
def test_the_real_kernel_refuses_a_non_dumpable_process():
    body = (
        "import ctypes, sys, time\n"
        "ctypes.CDLL(None).prctl(4, {flag}, 0, 0, 0)\n"
        "print('ready', flush=True)\n"
        "time.sleep(60)\n"
    )
    inspector = plinux.LinuxInspector()
    for flag, expected in ((1, True), (0, False)):
        child = subprocess.Popen(
            [sys.executable, "-c", body.format(flag=flag)],
            stdout=subprocess.PIPE,
        )
        try:
            assert child.stdout is not None
            assert child.stdout.readline().strip() == b"ready"
            assert (inspector.info(child.pid) is not None) is expected
        finally:
            child.kill()
            child.wait()


# -------- Linux hardening --------


class PrctlLibc:
    def __init__(self, set_result: int = 0, get_result: int = 0):
        self.set_result, self.get_result = set_result, get_result
        self.calls: List[tuple] = []

    def prctl(self, *args):
        self.calls.append(args)
        return self.set_result if args[0] == hd.PR_SET_DUMPABLE else self.get_result


def test_the_broker_turns_dumpable_off_and_reads_it_back():
    libc = PrctlLibc()
    hd.set_non_dumpable(libc)
    assert libc.calls == [
        (hd.PR_SET_DUMPABLE, 0, 0, 0, 0),
        (hd.PR_GET_DUMPABLE, 0, 0, 0, 0),
    ]


def test_a_failed_set_dumpable_stops_the_broker():
    with pytest.raises(kerrors.BrokerError, match="non-dumpable"):
        hd.set_non_dumpable(PrctlLibc(set_result=-1))


def test_a_process_that_reads_back_dumpable_stops_the_broker():
    with pytest.raises(kerrors.BrokerError, match="non-dumpable"):
        hd.set_non_dumpable(PrctlLibc(get_result=1))


def test_linux_hardening_sets_the_core_limit_and_dumpable(monkeypatch):
    limits: List[tuple] = []
    monkeypatch.setattr(resource, "setrlimit", lambda *args: limits.append(args))
    monkeypatch.setattr(cfg, "PLATFORM", "linux")
    libc = PrctlLibc()
    hd.harden(libc=libc)
    assert limits == [(resource.RLIMIT_CORE, (0, 0))]
    assert libc.calls[0] == (hd.PR_SET_DUMPABLE, 0, 0, 0, 0)


@on_linux
def test_a_hardened_broker_process_reads_back_non_dumpable():
    code = (
        "import ctypes\n"
        "from keysteward.harden import harden\n"
        "harden()\n"
        "print(ctypes.CDLL(None).prctl(3, 0, 0, 0, 0))\n"
    )
    out = subprocess.run(
        [sys.executable, "-I", "-c", code], capture_output=True, check=True
    )
    assert out.stdout.strip() == b"0"


@pytest.mark.parametrize("level", ["0\n", "1\n"])
def test_the_broker_refuses_to_start_below_yama_level_2(short_dir, level):
    scope = short_dir / "ptrace_scope"
    scope.write_text(level)
    with pytest.raises(kerrors.BrokerError, match=f"ptrace_scope is {level.strip()}"):
        hd.refuse_weak_ptrace_scope(str(scope))


@pytest.mark.parametrize("level", ["2\n", "3\n"])
def test_the_broker_starts_at_yama_level_2_or_more(short_dir, level):
    scope = short_dir / "ptrace_scope"
    scope.write_text(level)
    hd.refuse_weak_ptrace_scope(str(scope))


@pytest.mark.parametrize("content", [None, "", "two\n", "-1\n"])
def test_a_missing_or_unreadable_yama_setting_refuses_the_start(short_dir, content):
    scope = short_dir / "ptrace_scope"
    if content is not None:
        scope.write_text(content)
    with pytest.raises(kerrors.BrokerError, match="ptrace_scope"):
        hd.refuse_weak_ptrace_scope(str(scope))


def start_as_linux(
    monkeypatch, short_dir, level, order, measured=False, pidfd=True, stand_in=None
):
    """Runs main as if on Linux, with hardening and the key read replaced by spies."""
    op = fake_op(short_dir, GOOD_OP)
    scope = short_dir / "ptrace_scope"
    scope.write_text(level)

    class SpyRunner(StandInRunner):
        def run(self, args, stdin, timeout):
            order.append("read")
            return super().run(args, stdin, timeout)

    monkeypatch.setattr(cfg, "PLATFORM", "linux")
    monkeypatch.setattr(hd, "YAMA_PTRACE_SCOPE", str(scope))
    monkeypatch.setattr(
        daemon, "harden", lambda *args, **kwargs: order.append("harden")
    )
    monkeypatch.setattr(daemon, "make_op_checker", lambda op_path: SpyRunner(op))
    monkeypatch.setattr(plinux, "_kernel_has_peerpidfd", lambda: pidfd)
    monkeypatch.setattr(kpeer.launch, "load_pin", lambda uid, folder=None: FAKE_PIN)
    # The unmeasured case is set explicitly: the shipped set includes Linux, and the
    # refusal must keep working for any OS that leaves it.
    monkeypatch.setattr(
        cfg,
        "MEASURED_PLATFORMS",
        frozenset({"darwin", "linux"}) if measured else frozenset({"darwin"}),
    )
    monkeypatch.delenv("CLAUDECODE", raising=False)
    monkeypatch.delenv("OPENCODE", raising=False)
    monkeypatch.delenv("KEY_BROKER_STAND_IN_VALUE", raising=False)
    if stand_in is not None:
        monkeypatch.setenv("KEY_BROKER_STAND_IN_VALUE", stand_in)
    monkeypatch.setenv("XDG_STATE_HOME", str(short_dir / "state"))
    monkeypatch.setenv("KEY_BROKER_STATUS", str(short_dir / "state" / "status"))
    config = write_config(short_dir, max_hours=0.0001)
    return daemon.main(["--config", str(config)])


def test_a_stand_in_broker_needs_no_yama_level_because_it_runs_no_op(
    monkeypatch, short_dir
):
    order: List[str] = []
    code = start_as_linux(
        monkeypatch, short_dir, "1\n", order, measured=True, stand_in="throwaway"
    )
    assert code == 0
    assert order == ["harden"]


@pytest.mark.parametrize("level", ["0\n", "1\n"])
def test_a_linux_start_below_yama_level_2_reads_nothing(
    monkeypatch, short_dir, capsys, level
):
    order: List[str] = []
    assert start_as_linux(monkeypatch, short_dir, level, order, measured=True) == 2
    assert order == ["harden"]
    assert "ptrace_scope" in capsys.readouterr().err


def test_a_linux_start_at_yama_level_2_hardens_then_reads(monkeypatch, short_dir):
    order: List[str] = []
    assert start_as_linux(monkeypatch, short_dir, "2\n", order, measured=True) == 0
    assert order == ["harden", "read"]


def test_a_linux_start_on_a_kernel_without_so_peerpidfd_refuses_before_any_key_read(
    monkeypatch, short_dir, capsys
):
    order: List[str] = []
    code = start_as_linux(
        monkeypatch, short_dir, "2\n", order, measured=True, pidfd=False
    )
    assert code == 2
    assert "read" not in order
    err = capsys.readouterr().err
    assert os.uname().release in err and "6.5" in err
    assert "R11" not in err


def test_a_kernel_with_so_peerpidfd_logs_no_residual(monkeypatch, short_dir, capsys):
    order: List[str] = []
    code = start_as_linux(
        monkeypatch, short_dir, "2\n", order, measured=True, pidfd=True
    )
    assert code == 0
    assert "R11" not in capsys.readouterr().err


# -------- Linux serves nobody until it is measured there --------


def test_the_measured_platforms_are_macos_and_linux_after_test_16():
    assert cfg.MEASURED_PLATFORMS == frozenset({"darwin", "linux"})


def test_an_unmeasured_linux_gets_the_inspector_that_serves_nobody():
    inspector = kpeer.make_inspector("linux", frozenset({"darwin"}))
    assert isinstance(inspector, pnone.NoInspector)
    assert inspector.peer(None) is None
    assert "measured" in inspector.reason


def test_a_measured_linux_with_a_trusted_launcher_gets_the_linux_inspector(
    monkeypatch,
):
    monkeypatch.setattr(kpeer.launch, "load_pin", lambda uid, folder=None: FAKE_PIN)
    inspector = kpeer.make_inspector(
        "linux", frozenset({"darwin", "linux"}), peerpidfd=True
    )
    assert isinstance(inspector, plinux.LinuxInspector)
    assert inspector.pin is FAKE_PIN


def test_a_kernel_without_peerpidfd_serves_nobody_with_why_kernel(monkeypatch):
    monkeypatch.setattr(
        os,
        "uname",
        lambda: type("Uname", (), {"release": "5.15.0-1-test"})(),
    )
    inspector = kpeer.make_inspector(
        "linux", frozenset({"darwin", "linux"}), peerpidfd=False
    )
    assert isinstance(inspector, pnone.NoInspector)
    assert "5.15.0-1-test" in inspector.reason and "6.5" in inspector.reason
    assert inspector.refusal_why == "kernel"
    monkeypatch.setattr(kpeer.launch, "load_pin", lambda uid, folder=None: FAKE_PIN)
    serving = kpeer.make_inspector(
        "linux", frozenset({"darwin", "linux"}), peerpidfd=True
    )
    assert isinstance(serving, plinux.LinuxInspector)
    unmeasured = kpeer.make_inspector("linux", frozenset({"darwin"}), peerpidfd=False)
    assert "measured" in unmeasured.reason


def test_a_connection_with_no_pidfd_is_refused():
    inspector = plinux.LinuxInspector(pidfd_alive=lambda fd: True)
    assert inspector.peer(FakePeerConn(77, pidfd=None)) is None


def test_a_measured_linux_without_a_launcher_serves_nobody(short_dir):
    inspector = kpeer.make_inspector(
        "linux", frozenset({"darwin", "linux"}), launcher_folder=str(short_dir)
    )
    assert isinstance(inspector, pnone.NoInspector)


def test_a_platform_with_no_layer_gets_the_inspector_that_serves_nobody():
    inspector = kpeer.make_inspector("win32", frozenset({"darwin", "linux", "win32"}))
    assert isinstance(inspector, pnone.NoInspector)


def test_an_unmeasured_linux_start_refuses_before_any_key_read(
    monkeypatch, short_dir, capsys
):
    order: List[str] = []
    code = start_as_linux(monkeypatch, short_dir, "2\n", order)
    assert code == 2
    assert order == []
    err = capsys.readouterr().err
    assert "measured" in err
    assert "serving STAND-IN" not in err


def test_an_unmeasured_linux_start_with_a_stand_in_still_refuses(
    monkeypatch, short_dir, capsys
):
    order: List[str] = []
    code = start_as_linux(monkeypatch, short_dir, "2\n", order, stand_in="throwaway")
    assert code == 2
    assert order == []


def test_a_measured_linux_start_still_reads(monkeypatch, short_dir):
    order: List[str] = []
    code = start_as_linux(monkeypatch, short_dir, "2\n", order, measured=True)
    assert code == 0
    assert order == ["harden", "read"]


# -------- Linux op trust --------


def test_an_op_owned_by_the_user_is_refused_on_linux(short_dir):
    op = fake_op(short_dir, "")
    with pytest.raises(kerrors.BrokerError, match="must be owned by root"):
        rlinux.check_root_owned_path(str(op))


@pytest.mark.skipif(not os.path.exists("/usr/bin/true"), reason="no /usr/bin/true")
def test_a_root_owned_op_under_root_owned_folders_is_trusted():
    assert rlinux.check_root_owned_path("/usr/bin/true") == os.path.realpath(
        "/usr/bin/true"
    )


def test_a_group_writable_ancestor_of_op_is_refused(short_dir):
    folder = short_dir / "opdir"
    folder.mkdir()
    op = fake_op(folder, "")
    folder.chmod(0o770)
    try:
        with pytest.raises(kerrors.BrokerError, match="group or others") as caught:
            rlinux.check_root_owned_path(str(op), owner=os.getuid())
        assert str(folder) in str(caught.value)
    finally:
        folder.chmod(0o700)


def test_a_root_owned_sticky_ancestor_is_not_accepted_for_op(short_dir):
    op = fake_op(short_dir, "")
    with pytest.raises(kerrors.BrokerError, match="group or others"):
        rlinux.check_root_owned_path(str(op), owner=os.getuid())
    # The same path passes the walk the config and the tools get.
    ktrust.check_trusted_path(str(op), os.getuid(), "op")


def allow_op(path: str) -> str:
    return path


def test_linux_op_runs_only_after_the_trust_check_and_returns_its_streams(short_dir):
    op = fake_op(
        short_dir,
        "data = sys.stdin.read()\nsys.stdout.write('got:' + data + ' ' + ' '.join(sys.argv[1:]))\n"
        "sys.stderr.write('note')\nsys.exit(3)\n",
    )
    seen: List[str] = []

    def trust(path: str) -> str:
        seen.append(path)
        return path

    before = open_fds()
    result = rlinux.LinuxOpRunner(str(op), trust=trust).run(["inject"], b"template", 20)
    assert result == rbase.OpResult(3, b"got:template inject", b"note")
    assert seen == [str(op)]
    assert open_fds() == before


def test_linux_op_runs_the_path_the_trust_check_judged_not_the_name_it_was_given(
    short_dir,
):
    # A link can be re-pointed between the check and the start, so the file that
    # was judged is the one that is started.
    op = fake_op(short_dir, "sys.stdout.write(sys.argv[0])\n")
    link = short_dir / "op-link"
    link.symlink_to(op)

    def judge(path: str) -> str:
        return os.path.realpath(path)

    result = rlinux.LinuxOpRunner(str(link), trust=judge).run([], b"", 20)
    assert result.stdout == os.path.realpath(op).encode()


def test_linux_op_that_fails_the_trust_check_is_never_started(short_dir):
    marker = short_dir / "ran"
    op = fake_op(short_dir, f"open({str(marker)!r}, 'w').write('x')\n")

    def refuse(path: str) -> str:
        raise kerrors.BrokerError("op must be owned by root")

    before = open_fds()
    with pytest.raises(kerrors.BrokerError, match="owned by root"):
        rlinux.LinuxOpRunner(str(op), trust=refuse).run(["inject"], b"t", 20)
    assert not marker.exists()
    assert open_fds() == before


def test_linux_op_that_cannot_be_started_leaks_no_descriptor(short_dir):
    before = open_fds()
    with pytest.raises(kerrors.BrokerError, match="cannot start op"):
        rlinux.LinuxOpRunner(str(short_dir / "missing"), trust=allow_op).run([], b"", 5)
    assert open_fds() == before


def test_linux_op_that_hangs_is_killed_at_the_deadline(short_dir):
    op = fake_op(short_dir, "import time\ntime.sleep(60)\n")
    before = open_fds()
    with pytest.raises(kerrors.BrokerError, match="did not finish"):
        rlinux.LinuxOpRunner(str(op), trust=allow_op).run([], b"x" * 4_000_000, 0.5)
    assert open_fds() == before


def test_linux_op_inherits_the_three_streams_and_no_other_descriptor(short_dir):
    leaked, other = os.pipe()
    os.set_inheritable(leaked, True)
    op = fake_op(
        short_dir,
        "import json, os\n"
        "names = [n for n in os.listdir('/dev/fd') if n.isdigit() and int(n) > 2]\n"
        "print(json.dumps([n for n in names if os.path.exists('/dev/fd/' + n)]))\n",
    )
    try:
        result = rlinux.LinuxOpRunner(str(op), trust=allow_op).run([], b"", 20)
    finally:
        os.close(leaked)
        os.close(other)
    assert result.returncode == 0
    assert json.loads(result.stdout) == []


def test_make_op_checker_builds_the_linux_runner_on_the_real_path(short_dir):
    op = fake_op(short_dir, "")
    link = short_dir / "link"
    link.symlink_to(op)
    runner = kruns.make_op_checker(str(link), platform="linux")
    assert isinstance(runner, rlinux.LinuxOpRunner)
    assert runner.path == os.path.realpath(op)


# -------- start command defaults on each OS --------


@pytest.mark.parametrize(
    ("platform", "expected"),
    [
        ("darwin", "home/Library/Logs/keysteward.log"),
        ("linux", "state/keysteward/keysteward.log"),
    ],
)
def test_start_puts_the_log_where_each_os_keeps_logs(
    short_dir, monkeypatch, platform, expected
):
    home = short_dir / "home"
    home.mkdir()
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_STATE_HOME", str(short_dir / "state"))
    monkeypatch.delenv("KEY_BROKER_LOG", raising=False)
    assert cli._paths()["log"] == str(short_dir / expected)
