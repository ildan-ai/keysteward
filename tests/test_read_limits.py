"""Configurable read limits: the two config keys, the ceilings fixed in code, the
audit field that names the refusing bound, and the budget line of `status`.

Every new name is reached at call time, so a missing name fails only the tests
that use it and the file still collects.
"""

import ast
import json
import math
import re
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest

from keysteward import audit as kaudit
from keysteward import cli, client, daemon, launcher_cmd
from keysteward import config as cfg
from keysteward import ratelimit as kratelimit
from keysteward import server as kserver
from keysteward.errors import BrokerError
from keysteward.peer import base as pbase
from test_broker import (
    FIVE,
    SENTINEL,
    SRC,
    START_ARGV,
    STATUS_ARGV,
    STOP_ARGV,
    AllowAll,
    FakeInspector,
    loaded_table,
    needs_a_served_platform,
    start_env,
    toml_text,
    write_config,
    write_config_text,
    write_tool,
)
from test_win_config import BASE as WINDOWS_BASE
from transport import socket_transport_only
from winfakes import FakeWin32

if sys.platform != "win32":
    from ptyrun import run_in_terminal

HOUR_KEY = "max_reads_per_hour"
MINUTE_KEY = "max_reads_per_service_per_minute"
HOUR_MESSAGE = "max_reads_per_hour must be a whole number from 1 to 1200"
MINUTE_MESSAGE = "max_reads_per_service_per_minute must be a whole number from 1 to 30"
KEYS = [(HOUR_KEY, HOUR_MESSAGE), (MINUTE_KEY, MINUTE_MESSAGE)]
RATE_LIMITED = {"ok": False, "code": "rate-limited"}
DEFAULT_LIMITS_LINE = (
    "limits: 600 reads an hour (default, ceiling 1200), "
    "12 reads a minute per service (default, ceiling 30)"
)
RAISED_LIMITS_LINE = (
    "limits: 7 reads an hour (config, ceiling 1200), "
    "3 reads a minute per service (config, ceiling 30)"
)
DEFAULT_HAND_OUT_LINE = (
    "hand-out limit: 30 reads an hour per service (default, ceiling 1200)"
)
FIRST = FIVE[0]


class Refuse:
    """A verifier that turns every peer away."""

    def verify(self, conn: socket.socket) -> Any:
        return pbase.PeerVerdict(None, 7)


def raw_config(directory: Path, *lines: str) -> Path:
    """A valid config whose top-level lines include the given raw TOML lines."""
    tool = write_tool(directory)
    text = toml_text({"services": list(FIVE)}) + "\n".join(lines) + "\n"
    text += toml_text(
        {
            "get_services": list(FIVE),
            "sanctioned": {"my-llm-cli": {"path": str(tool), "services": list(FIVE)}},
        }
    )
    return write_config_text(directory, text)


def fake_clock() -> Tuple[List[float], Callable[[], float]]:
    now = [0.0]
    return now, lambda: now[0]


def refused_with(path: Path, message: str) -> None:
    with pytest.raises(BrokerError) as info:
        cfg.load_config(str(path))
    assert str(info.value) == message


# -------- 1. the default is unchanged --------


def test_a_config_with_neither_key_loads_the_literal_defaults(short_dir):
    config = cfg.load_config(str(write_config(short_dir)))
    assert config.max_reads_per_hour == 600
    assert config.max_reads_per_service_per_minute == 12
    assert config.read_limit_sources == ("default", "default")


def test_the_default_limiter_admits_600_an_hour_and_refuses_the_601st():
    now, clock = fake_clock()
    limiter = kratelimit.read_limiter(600, 12, now=clock)
    # One request a second across five services is 12 a minute for each, inside
    # the per-service bound, so only the hourly total can refuse.
    answers = []
    for second in range(3600):
        now[0] = float(second)
        answers.append(limiter.admit(FIVE[second % 5]))
    assert answers.count(True) == 600
    assert answers[:600] == [True] * 600
    assert answers[600] is False


def test_the_default_limiter_admits_12_a_minute_for_one_service():
    now, clock = fake_clock()
    limiter = kratelimit.read_limiter(600, 12, now=clock)
    assert [limiter.admit_why(FIRST) for _ in range(12)] == [None] * 12
    assert limiter.admit_why(FIRST) == "service-minute"
    assert limiter.admit_why(FIVE[1]) is None


# -------- 2. above the ceiling is refused --------


@pytest.mark.parametrize(
    ("key", "message", "value"),
    [
        (HOUR_KEY, HOUR_MESSAGE, 1201),
        (HOUR_KEY, HOUR_MESSAGE, 5000),
        (MINUTE_KEY, MINUTE_MESSAGE, 31),
        (MINUTE_KEY, MINUTE_MESSAGE, 100),
    ],
)
def test_a_value_above_its_ceiling_is_refused_with_the_bound(
    short_dir, key, message, value
):
    refused_with(write_config(short_dir, **{key: value}), message)


def test_the_ceilings_themselves_load(short_dir):
    config = cfg.load_config(
        str(write_config(short_dir, **{HOUR_KEY: 1200, MINUTE_KEY: 30}))
    )
    assert config.max_reads_per_hour == 1200
    assert config.max_reads_per_service_per_minute == 30
    assert config.read_limit_sources == ("config", "config")


def plain_terminal(monkeypatch, short_dir: Path, config: Path) -> None:
    for name in ("CLAUDECODE", "OPENCODE", "KEYSTEWARD_STAND_IN_VALUE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(short_dir / "state"))
    monkeypatch.setenv("KEYSTEWARD_LOG", str(short_dir / "broker.log"))
    monkeypatch.setenv("KEYSTEWARD_STATUS", str(short_dir / "state" / "status"))
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(config))
    monkeypatch.setattr(cfg, "MEASURED_PLATFORMS", frozenset({"darwin", "linux"}))


def start_in_process(monkeypatch, short_dir: Path, config: Path):
    """Runs `start` with the launch replaced; returns what it said, in order."""
    plain_terminal(monkeypatch, short_dir, config)
    events: List[Tuple[str, ...]] = []
    monkeypatch.setattr(
        cli,
        "_say",
        lambda text, *, err=False: events.append(("err" if err else "out", text)),
    )
    monkeypatch.setattr(cli, "_launch", lambda paths: events.append(("launch",)) or 0)
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    # Linux start also prints the launcher; these tests are about the rest.
    monkeypatch.setattr(launcher_cmd, "start_lines", lambda *a, **k: [])
    return events


class Backend:
    """Stands in for every call that would reach the password manager."""

    def __init__(self, monkeypatch) -> None:
        self.calls: List[str] = []
        monkeypatch.setattr(daemon, "harden", lambda *a: self.calls.append("harden"))
        monkeypatch.setattr(
            daemon, "refuse_weak_ptrace_scope", lambda *a: self.calls.append("ptrace")
        )
        monkeypatch.setattr(
            daemon, "read_keys", lambda *a, **k: self.calls.append("read")
        )
        monkeypatch.setattr(
            daemon, "make_op_checker", lambda *a: self.calls.append("checker")
        )


@pytest.mark.parametrize(("key", "message"), KEYS)
def test_a_too_large_value_stops_start_and_the_daemon_before_any_backend_call(
    short_dir, monkeypatch, capsys, key, message
):
    config = write_config(short_dir, **{key: 5000})
    events = start_in_process(monkeypatch, short_dir, config)
    assert cli.start() == 1
    assert ("err", f"keysteward: {message}") in events
    assert ("launch",) not in events
    backend = Backend(monkeypatch)
    capsys.readouterr()
    assert daemon.main(["--config", str(config)]) == 2
    assert unstamped(capsys.readouterr().err) == f"keysteward: {message}\n"
    assert backend.calls == []


# -------- 3. below 1 is refused --------


@pytest.mark.parametrize(("key", "message"), KEYS)
@pytest.mark.parametrize("value", [0, -1, -600])
def test_a_value_below_one_is_refused(short_dir, key, message, value):
    refused_with(write_config(short_dir, **{key: value}), message)


def test_a_limit_of_one_loads_and_admits_exactly_one_read(short_dir):
    config = cfg.load_config(str(write_config(short_dir, **{HOUR_KEY: 1})))
    assert config.max_reads_per_hour == 1
    now, clock = fake_clock()
    by_hour = kratelimit.read_limiter(1, 12, now=clock)
    assert by_hour.admit(FIRST) is True
    assert by_hour.admit_why(FIVE[1]) == "hour"
    by_minute = kratelimit.read_limiter(600, 1, now=clock)
    assert by_minute.admit(FIRST) is True
    assert by_minute.admit_why(FIRST) == "service-minute"


# -------- 4. a wrong type is refused --------

WRONG_TYPES = [
    "600.0",
    "12.5",
    '"600"',
    "true",
    "false",
    "[600]",
    "{a = 1}",
    "1979-05-27",
]


@pytest.mark.parametrize(("key", "message"), KEYS)
@pytest.mark.parametrize("literal", WRONG_TYPES)
def test_a_value_that_is_not_a_whole_number_is_refused(
    short_dir, key, message, literal
):
    refused_with(raw_config(short_dir, f"{key} = {literal}"), message)


@pytest.mark.parametrize(("key", "message"), KEYS)
def test_the_refusal_never_echoes_the_value(short_dir, key, message):
    path = raw_config(short_dir, f'{key} = "{SENTINEL}"')
    with pytest.raises(BrokerError) as info:
        cfg.load_config(str(path))
    assert str(info.value) == message
    assert SENTINEL not in str(info.value)


@pytest.mark.parametrize("key", [HOUR_KEY, MINUTE_KEY])
def test_a_key_set_once_loads_and_a_key_set_twice_is_refused(short_dir, key):
    once = cfg.load_config(str(raw_config(short_dir, f"{key} = 7")))
    assert 7 in (once.max_reads_per_hour, once.max_reads_per_service_per_minute)
    path = raw_config(short_dir, f"{key} = 7", f"{key} = 8")
    with pytest.raises(BrokerError, match="is not valid TOML"):
        cfg.load_config(str(path))


# -------- 5. nothing is clamped --------


@pytest.mark.parametrize(
    ("good", "bad", "message"),
    [
        (f"{HOUR_KEY} = 600", f"{MINUTE_KEY} = 31", MINUTE_MESSAGE),
        (f"{MINUTE_KEY} = 12", f"{HOUR_KEY} = 1201", HOUR_MESSAGE),
    ],
    ids=["bad-minute", "bad-hour"],
)
def test_a_bad_key_next_to_a_good_one_yields_no_config_and_no_launch(
    short_dir, monkeypatch, good, bad, message
):
    path = raw_config(short_dir, good, bad)
    refused_with(path, message)
    events = start_in_process(monkeypatch, short_dir, path)
    assert cli.start() == 1
    assert ("err", f"keysteward: {message}") in events
    assert ("launch",) not in events


# -------- 6. the ceiling is not reachable from outside --------


def test_no_environment_variable_changes_a_limit(short_dir, monkeypatch):
    monkeypatch.setenv("KEYSTEWARD_MAX_READS_PER_HOUR", "1200")
    monkeypatch.setenv("KEYSTEWARD_MAX_READS_CEILING", "5000")
    monkeypatch.setenv("KEYSTEWARD_READ_LIMIT", "5000")
    config = cfg.load_config(str(write_config(short_dir)))
    assert (config.max_reads_per_hour, config.max_reads_per_service_per_minute) == (
        600,
        12,
    )


def test_a_ceiling_key_and_a_limits_table_are_refused_on_macos_and_linux(short_dir):
    with pytest.raises(BrokerError, match="unknown config field max_reads_ceiling"):
        cfg.load_config(str(write_config(short_dir, max_reads_ceiling=5000)))
    # [limits] lowers only where a proxy table exists; none is here.
    limits_line = "limits needs at least one [proxy.<SERVICE>] table"
    with pytest.raises(BrokerError, match=re.escape(limits_line)):
        cfg.load_config(str(write_config(short_dir, limits={"per_hour": 5000})))


def test_the_limiter_module_reads_nothing_from_outside_and_the_ceilings_are_defined_once():
    text = (SRC / "ratelimit.py").read_text()
    for word in ("environ", "getenv", "config", "open("):
        assert word not in text
    sources = "\n".join(path.read_text() for path in SRC.glob("*.py"))
    assert sources.count("HOUR_CEILING =") == 1
    assert sources.count("SERVICE_MINUTE_CEILING =") == 1
    assert kratelimit.HOUR_CEILING == 1200
    assert kratelimit.SERVICE_MINUTE_CEILING == 30


@pytest.mark.parametrize(
    "total, per_service, message",
    [
        (1201, 12, HOUR_MESSAGE),
        (600, 31, MINUTE_MESSAGE),
        (0, 12, HOUR_MESSAGE),
        (600, 0, MINUTE_MESSAGE),
        (True, 12, HOUR_MESSAGE),
        (600, True, MINUTE_MESSAGE),
        (600.0, 12, HOUR_MESSAGE),
        (600, 12.0, MINUTE_MESSAGE),
        ("600", 12, HOUR_MESSAGE),
        (None, 12, HOUR_MESSAGE),
    ],
)
def test_the_factory_refuses_a_value_the_config_would_refuse(
    total, per_service, message
):
    with pytest.raises(BrokerError) as info:
        kratelimit.read_limiter(total, per_service)
    assert str(info.value) == message


def test_the_factory_accepts_the_ceilings():
    limiter = kratelimit.read_limiter(1200, 30)
    assert (limiter.total, limiter.per_service) == (1200, 30)


def test_the_daemon_builds_the_read_limiter_only_through_the_factory():
    text = (SRC / "daemon.py").read_text()
    assert "read_limiter(" in text
    assert "RateLimiter(" not in text


@pytest.mark.parametrize(
    "limiter",
    [
        lambda: kratelimit.RateLimiter(total=1201),
        lambda: kratelimit.RateLimiter(per_service=31),
        # NaN is false against every comparison, so a plain "above" test misses it.
        lambda: kratelimit.RateLimiter(total=math.nan),
        lambda: kratelimit.RateLimiter(per_service=math.nan),
        lambda: kratelimit.RateLimiter(total=math.inf),
    ],
    ids=["hour", "minute", "hour-nan", "minute-nan", "hour-inf"],
)
def test_a_server_refuses_a_limiter_built_past_a_ceiling(short_dir, limiter):
    with pytest.raises(BrokerError):
        kserver.Server(
            loaded_table(),
            AllowAll(),
            str(short_dir / "run" / "b.sock"),
            services=FIVE,
            log=lambda line: None,
            elapsed=lambda: 0.0,
            max_seconds=3600.0,
            scopes={"my-llm-cli": FIVE},
            get_services=FIVE,
            limiter=limiter(),
        )


def test_a_server_accepts_a_limiter_at_the_ceilings_and_defaults_without_one(
    short_dir,
):
    def build(limiter):
        return kserver.Server(
            loaded_table(),
            AllowAll(),
            str(short_dir / "run" / "b.sock"),
            services=FIVE,
            log=lambda line: None,
            elapsed=lambda: 0.0,
            max_seconds=3600.0,
            scopes={"my-llm-cli": FIVE},
            get_services=FIVE,
            limiter=limiter,
        )

    build(kratelimit.RateLimiter(total=1200, per_service=30))
    default = build(None)
    assert (default._limiter.total, default._limiter.per_service) == (600, 12)


# -------- 7. a raised limit works end to end --------


def ask_socket(path: str, service: str) -> Dict[str, Any]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(5)
        conn.connect(path)
        conn.sendall(json.dumps({"v": 1, "service": service}).encode() + b"\n")
        data = b""
        while not data.endswith(b"\n"):
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
    answer: Dict[str, Any] = json.loads(data)
    return answer


def serve_in_process(
    monkeypatch,
    short_dir: Path,
    config: Path,
    requests: List[str],
    after: Optional[Callable[[], None]] = None,
) -> Tuple[int, List[Dict[str, Any]]]:
    """Runs the daemon in this process; `requests` go to its socket, in order."""
    plain_terminal(monkeypatch, short_dir, config)
    sock = str(short_dir / "run" / "b.sock")
    monkeypatch.setenv("KEYSTEWARD_SOCKET", sock)
    monkeypatch.setenv("KEYSTEWARD_STAND_IN_VALUE", "throwaway-nonce")
    answers: List[Dict[str, Any]] = []

    def drive(server, *, heartbeat, **_ignored) -> None:
        answers.extend(ask_socket(sock, name) for name in requests)
        heartbeat()
        if after is not None:
            after()

    monkeypatch.setattr(daemon, "harden", lambda *a: None)
    monkeypatch.setattr(daemon, "make_inspector", lambda: FakeInspector(None, {}))
    monkeypatch.setattr(daemon, "start_notes", lambda inspector: [])
    monkeypatch.setattr(
        daemon, "PeerVerifier", lambda inspector, sanctioned, uid, **_: AllowAll()
    )
    monkeypatch.setattr(daemon, "run_until_done", drive)
    return daemon.main(["--config", str(config)]), answers


@socket_transport_only
def test_a_config_of_seven_and_three_limits_the_served_broker(monkeypatch, short_dir):
    config = write_config(short_dir, **{HOUR_KEY: 7, MINUTE_KEY: 3})
    requests = [FIRST] * 4 + [FIVE[1]] * 3 + [FIVE[2]] + [FIVE[3]]
    code, answers = serve_in_process(monkeypatch, short_dir, config, requests)
    assert code == 0
    refused = [answer == RATE_LIMITED for answer in answers]
    # The 4th read of one service inside a minute, then the 8th read overall.
    assert refused == [False] * 3 + [True] + [False] * 4 + [True]


@socket_transport_only
def test_the_status_line_after_a_served_run_shows_the_spent_budget(
    monkeypatch, short_dir, capsys
):
    config = write_config(short_dir, **{HOUR_KEY: 7, MINUTE_KEY: 3})
    requests = [FIRST] * 4 + [FIVE[1]] * 3 + [FIVE[2]]
    seen: Dict[str, Any] = {}

    def look() -> None:
        capsys.readouterr()
        seen["code"] = cli.status()
        seen["out"] = capsys.readouterr().out
        seen["file"] = json.loads((short_dir / "state" / "status").read_text())

    code, _ = serve_in_process(monkeypatch, short_dir, config, requests, after=look)
    assert code == 0 and seen["code"] == 0
    assert seen["file"]["limits"] == {"hour": 7, "service_minute": 3}
    assert seen["file"]["hour_used"] == 7
    assert seen["file"]["minute_used"] == {FIRST: 3, FIVE[1]: 3, FIVE[2]: 1}
    budget = [x for x in without_launcher_line(seen["out"]) if x.startswith("budget:")]
    assert budget == [
        "budget: 7 of 7 reads used in the last hour, 0 left; per service last "
        f"minute: {FIRST} 3 of 3, {FIVE[1]} 3 of 3, {FIVE[2]} 1 of 3 "
        "(as of the last beat)"
    ]


# -------- 8. Windows --------


@pytest.fixture
def windows(monkeypatch) -> FakeWin32:
    monkeypatch.setattr(cfg, "PLATFORM", "win32")
    return FakeWin32()


def windows_load(directory: Path, text: str, win: FakeWin32) -> cfg.Config:
    path = directory / "config.toml"
    path.write_text(text)
    return cfg.load_config(str(path), win=win)


@pytest.mark.parametrize("key", [HOUR_KEY, MINUTE_KEY])
def test_each_key_is_refused_on_windows_with_the_limits_reason(tmp_path, windows, key):
    text = WINDOWS_BASE.replace("user_sid", f"{key} = 7\nuser_sid", 1)
    with pytest.raises(BrokerError) as info:
        windows_load(tmp_path, text, windows)
    assert (
        str(info.value) == f"{key} is for macOS and Linux only; on Windows use [limits]"
    )


def test_the_windows_limits_table_still_lowers_and_never_raises(tmp_path, windows):
    lowered = windows_load(
        tmp_path, WINDOWS_BASE + "\n[limits]\nper_hour = 600\n", windows
    )
    assert lowered.limits.per_hour == 600
    with pytest.raises(BrokerError, match="limits.per_hour"):
        windows_load(tmp_path, WINDOWS_BASE + "\n[limits]\nper_hour = 1201\n", windows)


def test_the_windows_service_does_not_read_the_new_keys_or_the_factory():
    for name in ("server_windows.py", "proxy.py"):
        text = (SRC / name).read_text()
        assert HOUR_KEY not in text and MINUTE_KEY not in text
        assert "read_limiter" not in text


# -------- 9. audit --------


@pytest.mark.parametrize(
    ("limiter", "bound"),
    [
        (lambda: kratelimit.read_limiter(2, 12), "hour"),
        (lambda: kratelimit.read_limiter(600, 2), "service-minute"),
    ],
    ids=["hour", "service-minute"],
)
def test_a_refusal_names_the_bound_that_refused(rig, limiter, bound):
    built = rig(clock=limiter())
    answers = [built.get(FIRST) for _ in range(3)]
    assert answers[2] == RATE_LIMITED
    refused = [line for line in built.lines if "result=rate-limited" in line]
    assert len(refused) == 1
    assert refused[0].endswith(f" result=rate-limited limit={bound} session=-")


def test_a_thousand_refusals_write_a_thousand_audit_lines(rig):
    built = rig(clock=kratelimit.RateLimiter(total=1))
    assert built.get(FIRST)["ok"] is True
    answers = [built.get(FIRST) for _ in range(1000)]
    assert answers == [RATE_LIMITED] * 1000
    refused = [line for line in built.lines if "result=rate-limited limit=hour" in line]
    assert len(refused) == 1000


def test_a_refusal_by_the_hourly_bound_is_not_reported_as_the_minute_bound(rig):
    built = rig(clock=kratelimit.read_limiter(1, 12))
    assert built.get(FIRST)["ok"] is True
    assert built.get(FIRST) == RATE_LIMITED
    assert built.lines[-1].endswith("result=rate-limited limit=hour session=-")


OK_LINE = re.compile(
    r"^audit \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ service=\S+ pid=\d+ mode=hand-out tool=\S+ result=ok session=-$"
)


def test_an_ok_line_keeps_its_old_shape(rig):
    built = rig()
    assert built.get(FIRST)["ok"] is True
    assert len(built.lines) == 1
    assert OK_LINE.fullmatch(built.lines[0])


def test_the_other_refusal_lines_end_at_their_result(rig):
    built = rig(Refuse())
    assert built.get(FIRST) == {"ok": False, "code": "peer-refused"}
    assert built.get("NOPE") == {"ok": False, "code": "unknown-service"}
    assert built.lines[0].endswith(" tool=none result=peer-refused session=-")
    assert built.lines[1].endswith(" tool=none result=unknown-service session=-")


def test_the_wire_answer_for_a_rate_limited_read_is_unchanged(rig):
    built = rig(clock=kratelimit.RateLimiter(total=0))
    assert built.get(FIRST) == RATE_LIMITED
    golden = json.loads(
        (Path(__file__).parent / "golden" / "contract.json").read_text()
    )
    assert golden["answers"]["rate-limited"] == json.dumps(RATE_LIMITED) + "\n"


def test_past_thirty_peer_refusals_a_minute_the_old_suppression_still_holds(rig):
    built = rig(Refuse())
    answers = [built.get(FIRST) for _ in range(31)]
    assert answers[29] == {"ok": False, "code": "peer-refused"}
    assert answers[30] == RATE_LIMITED
    audited = [line for line in built.lines if "result=peer-refused" in line]
    summaries = [line for line in built.lines if "audit suppressed" in line]
    assert len(audited) == 30
    assert len(summaries) == 1
    assert not any("limit=" in line for line in audited)


def test_concurrent_refusals_by_both_bounds_each_carry_their_own_reason():
    # One limiter, hour full: A has used its minute, C has not. A is refused by
    # the per-service bound and C by the hourly one, at the same moment.
    limiter = kratelimit.RateLimiter(total=2, per_service=1)
    assert limiter.admit("A") is True
    assert limiter.admit("B") is True
    plan = [("A", "service-minute"), ("C", "hour")] * 20
    barrier = threading.Barrier(len(plan))
    results: List[Tuple[str, Any]] = []
    lock = threading.Lock()

    def call(name: str, expected: str) -> None:
        barrier.wait()
        try:
            got: Any = limiter.admit_why(name)
        except Exception as exc:  # recorded, so the assertion below reports it
            got = repr(exc)
        with lock:
            results.append((expected, got))

    threads = [threading.Thread(target=call, args=item) for item in plan]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert [got for expected, got in results if got != expected] == []
    assert len(results) == len(plan)


def test_admit_is_admit_why_returning_none():
    now, clock = fake_clock()
    limiter = kratelimit.RateLimiter(clock, total=2, per_service=1)
    assert limiter.admit_why(FIRST) is None
    assert limiter.admit(FIRST) is False
    assert limiter.admit_why(FIRST) == "service-minute"
    assert limiter.admit(FIVE[1]) is True
    # The hour is now full. A service still inside its minute is named by its own
    # bound; any other service is refused by the hour.
    assert limiter.admit_why(FIRST) == "service-minute"
    assert limiter.admit_why(FIVE[2]) == "hour"


def test_usage_counts_the_trailing_windows_and_drops_what_expired():
    now, clock = fake_clock()
    limiter = kratelimit.RateLimiter(clock)
    assert limiter.usage() == (0, {})
    for service in (FIRST, FIRST, FIVE[1]):
        assert limiter.admit(service) is True
    assert limiter.usage() == (3, {FIRST: 2, FIVE[1]: 1})
    now[0] = 61.0
    assert limiter.admit(FIVE[2]) is True
    assert limiter.usage() == (4, {FIVE[2]: 1})
    now[0] = 3601.0
    assert limiter.usage() == (1, {})


# -------- 10. start and log lines --------


def test_start_prints_the_default_limits_after_the_tools_and_before_the_launch(
    short_dir, monkeypatch
):
    config = write_config(short_dir)
    events = start_in_process(monkeypatch, short_dir, config)
    assert cli.start() == 0
    # The path block (its own test: test_start_paths.py) follows the limits.
    path_lines = [e for e in events if e[0] == "out" and e[1].startswith("  socket: ")]
    assert len(path_lines) == 1
    rest = [
        e
        for e in events
        if e[0] != "out"
        or not (e[1].startswith(("  socket: ", "  log: ", "  status: ", "  service: ")))
        and e[1] != "paths this start will use:"
    ]
    assert rest == [
        ("out", "sanctioned tools this start will serve:"),
        ("out", f"  my-llm-cli: {short_dir / 'my-llm-cli'}"),
        ("out", f"    services: {', '.join(FIVE)}"),
        (
            "out",
            "these services give the key to the listed program: " + ", ".join(FIVE),
        ),
        ("out", "these services are served by proxy: none"),
        ("out", DEFAULT_LIMITS_LINE),
        ("out", DEFAULT_HAND_OUT_LINE),
        ("launch",),
    ]
    assert events.index(path_lines[0]) > events.index(("out", DEFAULT_LIMITS_LINE))
    assert events.index(path_lines[0]) < events.index(("launch",))


def test_start_prints_config_for_a_key_the_file_sets(short_dir, monkeypatch):
    config = write_config(short_dir, **{HOUR_KEY: 7, MINUTE_KEY: 3})
    events = start_in_process(monkeypatch, short_dir, config)
    assert cli.start() == 0
    assert ("out", RAISED_LIMITS_LINE) in events
    assert events.index(("out", RAISED_LIMITS_LINE)) < events.index(("launch",))


def test_start_marks_only_the_key_the_file_sets(short_dir, monkeypatch):
    config = write_config(short_dir, **{MINUTE_KEY: 3})
    events = start_in_process(monkeypatch, short_dir, config)
    assert cli.start() == 0
    assert (
        "out",
        "limits: 600 reads an hour (default, ceiling 1200), "
        "3 reads a minute per service (config, ceiling 30)",
    ) in events


def unstamped(text: str) -> str:
    """A service log line without the time after its prefix, to compare its text."""
    return re.sub(
        r"^keysteward: \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ",
        "keysteward: ",
        text,
        flags=re.M,
    )


DEFAULT_LOG_LINE = (
    "keysteward: limits reads_per_hour=600 "
    "reads_per_service_per_minute=12 source=default,default proxy_connections=8"
)
CONFIG_LOG_LINE = (
    "keysteward: limits reads_per_hour=7 "
    "reads_per_service_per_minute=3 source=config,config proxy_connections=8"
)
HOUR_ONLY_LOG_LINE = (
    "keysteward: limits reads_per_hour=7 "
    "reads_per_service_per_minute=12 source=config,default proxy_connections=8"
)


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({}, DEFAULT_LOG_LINE),
        ({HOUR_KEY: 7, MINUTE_KEY: 3}, CONFIG_LOG_LINE),
        ({HOUR_KEY: 7}, HOUR_ONLY_LOG_LINE),
    ],
    ids=["defaults", "both", "hour-only"],
)
def test_the_daemon_logs_one_limits_line(
    monkeypatch, short_dir, capsys, fields, expected
):
    config = write_config(short_dir, **fields)
    code, _ = serve_in_process(monkeypatch, short_dir, config, [])
    assert code == 0
    logged = [
        text
        for text in unstamped(capsys.readouterr().err).splitlines()
        if text.startswith("keysteward: limits ")
    ]
    assert logged == [expected]


def test_a_value_of_the_sentinel_kind_reaches_neither_start_nor_the_daemon_log(
    short_dir, monkeypatch, capsys
):
    config = raw_config(short_dir, f'{HOUR_KEY} = "{SENTINEL}"')
    events = start_in_process(monkeypatch, short_dir, config)
    assert cli.start() == 1
    assert ("err", f"keysteward: {HOUR_MESSAGE}") in events
    assert SENTINEL not in repr(events)
    Backend(monkeypatch)
    capsys.readouterr()
    assert daemon.main(["--config", str(config)]) == 2
    err = unstamped(capsys.readouterr().err)
    assert err == f"keysteward: {HOUR_MESSAGE}\n"
    assert SENTINEL not in err


# -------- 11. status --------


def budget_limiter() -> kratelimit.RateLimiter:
    """37 reads in the hour, the last two of them (one service) inside the minute."""
    now, clock = fake_clock()
    limiter = kratelimit.RateLimiter(clock, total=600, per_service=12)
    for second in range(1, 36):
        now[0] = float(second)
        assert limiter.admit(FIVE[second % 5]) is True
    now[0] = 100.0
    assert limiter.admit(FIRST) is True
    assert limiter.admit(FIRST) is True
    return limiter


def write_status(
    short_dir: Path, monkeypatch, limiter: Optional[kratelimit.RateLimiter]
) -> None:
    status = short_dir / "status"
    monkeypatch.setenv("KEYSTEWARD_STATUS", str(status))

    def budget() -> Dict[str, Any]:
        assert limiter is not None
        hour, minute = limiter.usage()
        return {
            "limits": {"hour": limiter.total, "service_minute": limiter.per_service},
            "hour_used": hour,
            "minute_used": minute,
        }

    kaudit.beat_writer(
        str(status),
        time.time,
        lambda: sorted(FIVE),
        lambda: time.time() + 600,
        budget=budget if limiter is not None else None,
    )()


def without_launcher_line(text: str) -> List[str]:
    """`status` adds a launcher line (Linux) and the paths block; these tests are
    about the budget, so both are left out."""
    paths_block = ("paths:", "  config:", "  state:", "  socket:")
    paths_block += ("  log:", "  status:", "  pid:")
    return [
        x
        for x in text.splitlines()
        if not x.startswith("launcher:") and not x.startswith(paths_block)
    ]


def test_the_budget_line_after_a_known_number_of_admissions(
    short_dir, monkeypatch, capsys
):
    write_status(short_dir, monkeypatch, budget_limiter())
    capsys.readouterr()
    assert cli.status() == 0
    lines = without_launcher_line(capsys.readouterr().out)
    assert lines[0].startswith("fresh: ")
    assert lines[1] == (
        "budget: 37 of 600 reads used in the last hour, 563 left; "
        f"per service last minute: {FIRST} 2 of 12 (as of the last beat)"
    )
    assert len(lines) == 2


def test_the_budget_line_drops_the_service_clause_when_no_minute_reads_remain(
    short_dir, monkeypatch, capsys
):
    write_status(short_dir, monkeypatch, kratelimit.RateLimiter(lambda: 0.0))
    capsys.readouterr()
    assert cli.status() == 0
    assert capsys.readouterr().out.splitlines()[1] == (
        "budget: 0 of 600 reads used in the last hour, 600 left (as of the last beat)"
    )


def test_a_status_file_without_budget_fields_says_so(short_dir, monkeypatch, capsys):
    write_status(short_dir, monkeypatch, None)
    assert set(json.loads((short_dir / "status").read_text())) == {
        "beat",
        "cap_at",
        "services",
    }
    capsys.readouterr()
    assert cli.status() == 0
    lines = without_launcher_line(capsys.readouterr().out)
    assert lines[0].startswith("fresh: ")
    assert lines[1:] == ["budget: not reported by this broker version"]


def test_the_beat_file_carries_the_budget_and_no_value(short_dir, monkeypatch):
    write_status(short_dir, monkeypatch, budget_limiter())
    data = json.loads((short_dir / "status").read_text())
    assert set(data) == {
        "beat",
        "cap_at",
        "services",
        "limits",
        "hour_used",
        "minute_used",
    }
    assert data["limits"] == {"hour": 600, "service_minute": 12}
    assert data["hour_used"] == 37
    assert data["minute_used"] == {FIRST: 2}
    assert SENTINEL not in json.dumps(data)


def good_status() -> Dict[str, Any]:
    now = time.time()
    return {
        "beat": now,
        "cap_at": now + 600,
        "services": [FIRST, FIVE[1]],
        "limits": {"hour": 600, "service_minute": 12},
        "hour_used": 5,
        "minute_used": {FIRST: 2},
    }


def with_field(field: str, value: Any) -> Callable[[Dict[str, Any]], None]:
    return lambda data: data.__setitem__(field, value)


def with_limit(field: str, value: Any) -> Callable[[Dict[str, Any]], None]:
    return lambda data: data["limits"].__setitem__(field, value)


def with_minute(name: str, value: Any) -> Callable[[Dict[str, Any]], None]:
    return lambda data: data["minute_used"].__setitem__(name, value)


def without(field: str) -> Callable[[Dict[str, Any]], None]:
    return lambda data: data.pop(field)


def with_names(name: str) -> Callable[[Dict[str, Any]], None]:
    def edit(data: Dict[str, Any]) -> None:
        data["services"] = [FIRST, name]
        data["minute_used"] = {name: 1}

    return edit


HOSTILE = {
    "negative-hour-used": with_field("hour_used", -1),
    "float-hour-used": with_field("hour_used", 1.5),
    "whole-float-hour-used": with_field("hour_used", 5.0),
    "bool-hour-used": with_field("hour_used", True),
    "huge-hour-used": with_field("hour_used", 10**30),
    "nan-hour-used": with_field("hour_used", math.nan),
    "infinite-hour-used": with_field("hour_used", math.inf),
    "string-hour-used": with_field("hour_used", "5"),
    "null-hour-used": with_field("hour_used", None),
    "hour-used-above-its-limit": with_field("hour_used", 601),
    "hour-limit-above-the-ceiling": with_limit("hour", 1201),
    "minute-limit-above-the-ceiling": with_limit("service_minute", 31),
    "float-hour-limit": with_limit("hour", 600.0),
    "bool-minute-limit": with_limit("service_minute", True),
    "zero-hour-limit": with_limit("hour", 0),
    "limits-not-a-table": with_field("limits", [600, 12]),
    "limits-missing-a-bound": lambda data: data["limits"].pop("service_minute"),
    "minute-name-not-in-services": with_minute("ZULU_API_KEY", 1),
    "negative-minute-count": with_minute(FIRST, -1),
    "float-minute-count": with_minute(FIRST, 1.5),
    "bool-minute-count": with_minute(FIRST, True),
    "string-minute-count": with_minute(FIRST, "2"),
    "minute-count-above-its-limit": with_minute(FIRST, 13),
    "minute-used-not-a-table": with_field("minute_used", [2]),
    "newline-in-a-name": with_names("A\nB"),
    "escape-in-a-name": with_names("A\x1b[31m"),
    "empty-name": with_names(""),
    "long-name": with_names("A" * 65),
    "only-limits": lambda data: [data.pop("hour_used"), data.pop("minute_used")],
    "only-hour-used": lambda data: [data.pop("limits"), data.pop("minute_used")],
    "no-minute-used": without("minute_used"),
    "no-limits": without("limits"),
    "no-hour-used": without("hour_used"),
}


@pytest.mark.parametrize("edit", HOSTILE.values(), ids=list(HOSTILE))
def test_a_hostile_status_file_reads_as_stale_and_prints_nothing_from_it(
    short_dir, monkeypatch, capsys, edit
):
    data = good_status()
    edit(data)
    status = short_dir / "status"
    status.write_text(json.dumps(data))
    monkeypatch.setenv("KEYSTEWARD_STATUS", str(status))
    capsys.readouterr()
    assert cli.status() == 1
    out = capsys.readouterr().out
    assert out.splitlines()[0] == "stale: the status file is unreadable"
    assert "budget:" not in out and "fresh:" not in out
    assert "\x1b" not in out and "A\nB" not in out
    assert "A" * 65 not in out


def test_an_unmodified_good_file_is_fresh(short_dir, monkeypatch, capsys):
    status = short_dir / "status"
    status.write_text(json.dumps(good_status()))
    monkeypatch.setenv("KEYSTEWARD_STATUS", str(status))
    capsys.readouterr()
    assert cli.status() == 0
    lines = without_launcher_line(capsys.readouterr().out)
    assert lines[1] == (
        "budget: 5 of 600 reads used in the last hour, 595 left; "
        f"per service last minute: {FIRST} 2 of 12 (as of the last beat)"
    )


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
def test_a_status_file_with_a_non_finite_number_text_is_stale(
    short_dir, monkeypatch, capsys, token
):
    text = json.dumps(good_status()).replace('"hour_used": 5', f'"hour_used": {token}')
    assert token in text
    status = short_dir / "status"
    status.write_text(text)
    monkeypatch.setenv("KEYSTEWARD_STATUS", str(status))
    capsys.readouterr()
    assert cli.status() == 1
    assert capsys.readouterr().out.splitlines()[0] == (
        "stale: the status file is unreadable"
    )


# -------- 12. the package never writes the config --------

FILE_CALLS = {
    "open",
    "os.open",
    "os.replace",
    "os.rename",
    "os.unlink",
    "os.remove",
    "os.chmod",
    "os.truncate",
}

PATH_METHODS = (".open", ".write_text", ".write_bytes", ".touch", ".unlink", ".rename")

# Every call in the package that opens, replaces, removes or changes a file, by the
# module and its first argument. Only the add command's calls write the config,
# which `start` and the daemon only read; a new call fails this list and needs a look.
KNOWN_FILE_CALLS = {
    "audit: os.open(tmp)",
    # The peer check reads a listed script's first line: read only, no link-follow.
    "base: os.open(path)",
    "audit: os.replace(tmp)",
    "audit: os.unlink(tmp)",
    "cli: open(os.open(tmp, flags, 384))",
    "cli: open(path)",
    "cli: os.chmod(path)",
    "cli: os.open(paths['pid'] + '.lock')",
    "cli: os.open(tmp)",
    "cli: os.replace(tmp)",
    "cli: os.unlink(path)",
    "config: open(real)",
    "daemon: os.unlink(beat_file)",
    "harden: open(shown)",
    "server: os.chmod(directory)",
    "server: os.open(self._path + '.lock')",
    "server: os.unlink(self._path)",
    "cli_windows: open(items.pop(0))",
    "rotating_log: os.open(path)",
    "rotating_log: os.open(self._path)",
    "rotating_log: os.rename(self._path)",
    "linux: open(os.path.join(folder, name))",
    "linux: open(os.path.join(folder, 'stat'))",
    # The session checks read the parent pid and terminal of each ancestor from the kernel's stat file.
    "session: open(os.path.join(folder, 'stat'))",
    # The cut file: opened with no link-follow and checked, rewritten at start
    # through a temp file, and read by the verb and the status line.
    "cuts: os.open(path)",
    "cuts: os.open(tmp)",
    "cuts: os.replace(tmp)",
    "cuts: os.unlink(tmp)",
    "session_cli: open(path)",
    "session_cli: open(status_file)",
    # The launcher's children, so a child forked before the launcher started is refused.
    "linux: open(os.path.join(folder, 'task', task, 'children'))",
    # The launcher: its digest, its interpreter's first bytes, a read of the Yama
    # level, a mode set on its own file, and the two links `launcher install` makes.
    "launch: open(os.path.join(folder, DIGEST_FILE))",
    "launch: open(path)",
    "launch: open(real)",
    "launcher_cmd: open(harden.YAMA_PTRACE_SCOPE)",
    "launcher_cmd: open(path)",
    "launcher_cmd: os.chmod(launcher)",
    "launcher_cmd: os.replace(temporary)",
    "launcher_cmd: os.unlink(temporary)",
    # The add command is the one operator verb that writes the config: it reads it
    # through the trusted walk, takes a lock file beside it, writes the new text
    # and a copy to temp files in its folder, shifts three previous copies and
    # renames the new text over it. `start` and the daemon never do.
    "keyadd: open(real)",
    "keyadd: os.open(folder)",
    "keyadd: os.open(path)",
    "keyadd: os.open(real + '.lock')",
    "keyadd: os.open(real)",
    "keyadd: os.replace(_slot(real, number))",
    "keyadd: os.replace(made[0])",
    "keyadd: os.replace(made[1])",
    "keyadd: os.replace(temp)",
    "keyadd: os.unlink(_slot(real, chosen))",
    "keyadd: os.unlink(_slot(real, number))",
    "keyadd: os.unlink(path)",
}


def file_calls(source: str, module: str) -> set:
    found = set()
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        name = ast.unparse(node.func)
        if name in FILE_CALLS or name.endswith(PATH_METHODS):
            first = ast.unparse(node.args[0]) if node.args else ""
            found.add(f"{module}: {name}({first})")
    return found


def test_the_package_makes_only_the_file_calls_it_is_known_to_make():
    found = set()
    for path in sorted(SRC.rglob("*.py")):
        found |= file_calls(path.read_text(), path.stem)
    assert found == KNOWN_FILE_CALLS


def test_the_inventory_sees_a_write_to_the_config_path():
    source = (
        "open(cfg.config_path(None), 'w')\n"
        "Path(config_path).write_text('x')\n"
        "Path(config_path).open('a')\n"
        "Path(config_path).touch()"
    )
    found = file_calls(source, "x")
    assert len(found) == 4
    assert not found & KNOWN_FILE_CALLS


@needs_a_served_platform
def test_a_start_status_stop_cycle_leaves_the_config_byte_for_byte(short_dir):
    where = short_dir / "cfg"
    where.mkdir()
    path = write_config(where, **{HOUR_KEY: 7, MINUTE_KEY: 3})
    before = path.read_bytes()
    env = start_env(short_dir, KEYSTEWARD_CONFIG=str(path))
    try:
        started = run_in_terminal(START_ARGV, capture_output=True, env=env, timeout=60)
        assert started.returncode == 0, started.stderr
        out = started.stdout.decode()
        assert RAISED_LIMITS_LINE in out
        assert "budget: 0 of 7 reads used in the last hour, 7 left" in out
        shown = subprocess.run(STATUS_ARGV, capture_output=True, env=env, timeout=60)
        assert shown.returncode == 0 and b"budget: 0 of 7" in shown.stdout
        log = unstamped(Path(env["KEYSTEWARD_LOG"]).read_text())
        assert (
            "keysteward: limits reads_per_hour=7 "
            "reads_per_service_per_minute=3 source=config,config"
        ) in log
    finally:
        stopped = run_in_terminal(STOP_ARGV, capture_output=True, env=env, timeout=60)
    assert stopped.returncode == 0 and b"stopped" in stopped.stdout
    assert path.read_bytes() == before


# -------- 13. the client's stderr shape --------

REFUSED_CODES = ("rate-limited", "peer-refused", "unknown-service", "malformed")
RESTART_CODES = ("not-loaded", "expired")


def client_error(short_dir: Path, monkeypatch, code: str) -> str:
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
    monkeypatch.setenv("KEYSTEWARD_SOCKET", str(path))
    try:
        with pytest.raises(RuntimeError) as info:
            client.fetch(FIRST)
    finally:
        thread.join()
        listener.close()
    return str(info.value)


@pytest.mark.parametrize("code", REFUSED_CODES)
@socket_transport_only
def test_a_refusal_prints_the_code_and_never_the_start_hint(
    short_dir, monkeypatch, code
):
    text = client_error(short_dir, monkeypatch, code)
    assert text == f"keysteward refused the request ({code})"
    assert client.START_HINT not in text
    assert "not running" not in text


@pytest.mark.parametrize("code", RESTART_CODES)
@socket_transport_only
def test_a_missing_key_prints_the_code_and_the_start_hint(short_dir, monkeypatch, code):
    text = client_error(short_dir, monkeypatch, code)
    assert text == f"keysteward holds no usable key ({code}); {client.START_HINT}"
