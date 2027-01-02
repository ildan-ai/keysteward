"""The hand-out hour ceiling, the per-program proxy connection setting, the
handler cap, the `limit=` audit field and the idle bound as a setting.

Each bound is read only from the trusted config file and is a fail-closed
refusal: a wrong value is refused at `start` and by `check`, never clamped.
"""

import json
import socket
import struct
import sys
import threading
import time
import types
from typing import Any, Dict, List

import pytest

from keysteward import cli, client_request
from keysteward import config as cfg
from keysteward import proxy as px
from keysteward import ratelimit as krl
from keysteward import server as kserver
from keysteward.errors import BrokerError
from keysteward.peer.base import PeerVerdict
from test_broker import SENTINEL, loaded_table
from test_proxy_admission import wait_for
from test_proxy_connections import proxy_toml
from test_read_limits import good_status, start_in_process, without_launcher_line
from test_unix_proxy import SERVICES, SOCKET_FOLDER, v2_line
from test_win_config import BASE as WINDOWS_BASE
from test_win_proxy import Rig, decode, header, proxy_config
from winfakes import (
    FakeClock,
    FakeUpstream,
    FakeUpstreamResponse,
    RecordingSink,
    ScriptedSource,
)

PER_PROGRAM = "max_proxy_connections_per_program"
IDLE = "proxy_idle_seconds"
HAND = "hand_out_max_per_hour"
PER_PROGRAM_MESSAGE = f"{PER_PROGRAM} must be a whole number from 1 to 16"
IDLE_MESSAGE = f"{IDLE} must be a whole number from 30 to 900"
HAND_MESSAGE = f"{HAND} must be a whole number from 1 to 1200"
BAD_LITERALS = ["0", '"4"', "4.0", "true", "false", "[4]", "-1"]


def refused(path, message):
    with pytest.raises(BrokerError) as info:
        cfg.load_config(str(path))
    assert str(info.value) == message


def summary_lines(capsys, config) -> List[str]:
    capsys.readouterr()
    cli._print_summary(config)
    return capsys.readouterr().out.splitlines()


def audit_of(rig) -> str:
    (line,) = rig.lines
    return line


# ------------------------------ T14.H: hand-out ------------------------------


def test_the_hand_out_ceiling_is_1200_and_the_default_is_30():
    assert (krl.HAND_OUT_PER_HOUR, krl.HAND_OUT_CEILING) == (30, 1200)


@pytest.mark.parametrize("value", [1, 30, 1200])
def test_the_hand_out_key_accepts_one_to_1200(short_dir, value):
    path = proxy_toml(short_dir, f"{HAND} = {value}")
    config = cfg.load_config(str(path))
    assert config.hand_out_max_per_hour == value
    assert config.hand_out_source == "config"


@pytest.mark.parametrize("literal", ["0", "1201", '"30"', "30.0", "true", "-5"])
def test_the_hand_out_key_refuses_a_bad_value_and_never_clamps(short_dir, literal):
    refused(proxy_toml(short_dir, f"{HAND} = {literal}"), HAND_MESSAGE)


def test_the_1201st_read_in_an_hour_is_refused_with_its_bound():
    limiter = krl.hand_out_limiter(1200)
    answers = [limiter.admit_through("svc", lambda _: None) for _ in range(1201)]
    assert answers[:1200] == [None] * 1200
    assert answers[1200] == "hand-out-hour"


def test_a_server_serves_a_limiter_at_the_new_ceiling(short_dir):
    assert krl.hand_out_limiter(1200).limit == 1200
    with pytest.raises(BrokerError):
        krl.hand_out_limiter(1201)


def test_the_hand_out_key_is_ignored_from_an_environment_variable(
    short_dir, monkeypatch
):
    for name in (
        "KEYSTEWARD_HAND_OUT_MAX_PER_HOUR",
        "HAND_OUT_MAX_PER_HOUR",
    ):
        monkeypatch.setenv(name, "1200")
    assert cfg.load_config(str(proxy_toml(short_dir))).hand_out_max_per_hour == 30


def test_a_hand_out_bound_above_the_total_warns_that_the_total_binds(short_dir, capsys):
    path = proxy_toml(short_dir, f"{HAND} = 1200", "max_reads_per_hour = 600")
    lines = summary_lines(capsys, cfg.load_config(str(path)))
    assert (
        "hand_out_max_per_hour 1200 is above max_reads_per_hour 600: "
        "the total binds first"
    ) in lines


def test_a_hand_out_bound_above_the_minute_bound_warns_that_it_binds(short_dir, capsys):
    path = proxy_toml(
        short_dir,
        f"{HAND} = 1200",
        "max_reads_per_hour = 1200",
        "max_reads_per_service_per_minute = 12",
    )
    lines = summary_lines(capsys, cfg.load_config(str(path)))
    assert (
        "hand_out_max_per_hour 1200 is above 60 times "
        "max_reads_per_service_per_minute 12 (720): the minute bound binds first"
    ) in lines


def test_the_laptop_values_warn_about_nothing(short_dir, capsys):
    path = proxy_toml(
        short_dir,
        f"{HAND} = 1200",
        "max_reads_per_hour = 1200",
        "max_reads_per_service_per_minute = 30",
    )
    lines = summary_lines(capsys, cfg.load_config(str(path)))
    assert not any(" is above " in line for line in lines)


def test_the_defaults_warn_about_nothing(short_dir, capsys):
    lines = summary_lines(capsys, cfg.load_config(str(proxy_toml(short_dir))))
    assert not any(" is above " in line for line in lines)


def test_start_prints_the_hand_out_warning_and_still_starts(short_dir, monkeypatch):
    path = proxy_toml(short_dir, f"{HAND} = 1200")
    events = start_in_process(monkeypatch, short_dir, path)
    assert cli.start() == 0
    assert (
        "out",
        "hand_out_max_per_hour 1200 is above max_reads_per_hour 600: "
        "the total binds first",
    ) in events
    assert ("launch",) in events


# --------------------------- T14.P: per-program number ---------------------------


def test_the_per_program_number_defaults_to_4(short_dir):
    config = cfg.load_config(str(proxy_toml(short_dir)))
    assert config.limits.per_tool_connections == 4
    assert config.proxy_per_program_source == "default"


@pytest.mark.parametrize("value", [1, 12, 16])
def test_a_valid_per_program_number_is_applied_and_reported(short_dir, value):
    path = proxy_toml(
        short_dir, "max_proxy_connections = 16", f"{PER_PROGRAM} = {value}"
    )
    config = cfg.load_config(str(path))
    assert config.limits.per_tool_connections == value
    assert config.proxy_per_program_source == "config"
    from keysteward.daemon import status_budget
    from keysteward.ratelimit import RateLimiter, hand_out_limiter

    data = status_budget(config, RateLimiter(), hand_out_limiter())
    assert data["proxy_connections"]["per_program"] == {
        "limit": value,
        "source": "config",
    }


@pytest.mark.parametrize("literal", BAD_LITERALS + ["17"])
def test_a_bad_per_program_number_is_refused_never_clamped(short_dir, literal):
    path = proxy_toml(
        short_dir, "max_proxy_connections = 16", f"{PER_PROGRAM} = {literal}"
    )
    refused(path, PER_PROGRAM_MESSAGE)


def test_a_repeated_per_program_key_is_refused(short_dir):
    path = proxy_toml(short_dir, f"{PER_PROGRAM} = 4", f"{PER_PROGRAM} = 5")
    with pytest.raises(BrokerError, match="is not valid TOML"):
        cfg.load_config(str(path))


def test_a_per_program_number_above_the_default_total_is_refused_not_cut(short_dir):
    refused(
        proxy_toml(short_dir, f"{PER_PROGRAM} = 9"),
        f"{PER_PROGRAM} (9) is above max_proxy_connections (8)",
    )


def test_a_per_program_number_above_the_set_total_is_refused(short_dir):
    refused(
        proxy_toml(short_dir, "max_proxy_connections = 6", f"{PER_PROGRAM} = 7"),
        f"{PER_PROGRAM} (7) is above max_proxy_connections (6)",
    )


def test_a_per_program_number_above_a_lowered_total_is_refused(short_dir):
    path = proxy_toml(short_dir, f"{PER_PROGRAM} = 7", "[limits]", "connections = 6")
    refused(path, f"{PER_PROGRAM} (7) is above max_proxy_connections (6)")


def test_the_per_program_number_beside_the_limits_table_is_refused(short_dir):
    path = proxy_toml(
        short_dir,
        "max_proxy_connections = 16",
        f"{PER_PROGRAM} = 12",
        "[limits]",
        "per_tool_connections = 2",
    )
    refused(
        path,
        f"{PER_PROGRAM} and [limits] per_tool_connections both set the "
        "per-program limit; set one",
    )


def test_the_limits_table_alone_still_only_lowers_the_per_program_number(short_dir):
    lowered = proxy_toml(short_dir, "[limits]", "per_tool_connections = 2")
    assert cfg.load_config(str(lowered)).limits.per_tool_connections == 2
    raised = proxy_toml(short_dir, "[limits]", "per_tool_connections = 5")
    with pytest.raises(BrokerError, match="can only be lowered"):
        cfg.load_config(str(raised))


def test_the_per_program_number_is_ignored_from_an_environment_variable(
    short_dir, monkeypatch
):
    for name in (
        "KEYSTEWARD_MAX_PROXY_CONNECTIONS_PER_PROGRAM",
        "KEYSTEWARD_PER_TOOL_CONNECTIONS",
    ):
        monkeypatch.setenv(name, "16")
    config = cfg.load_config(str(proxy_toml(short_dir)))
    assert config.limits.per_tool_connections == 4


def test_a_v2_request_field_cannot_set_the_per_program_number():
    line = v2_line(body=b"{}", **{PER_PROGRAM: 16})
    with pytest.raises(px.Malformed, match="wrong fields"):
        px.parse_request_header(line, cfg.DEFAULT_LIMITS, version=2)


@pytest.mark.parametrize("key", [PER_PROGRAM, IDLE])
def test_windows_refuses_the_new_keys_and_its_limits_table_is_unchanged(
    tmp_path, monkeypatch, key
):
    from winfakes import FakeWin32

    monkeypatch.setattr(cfg, "PLATFORM", "win32")
    path = tmp_path / "config.toml"
    path.write_text(WINDOWS_BASE.replace("user_sid", f"{key} = 12\nuser_sid", 1))
    with pytest.raises(BrokerError) as info:
        cfg.load_config(str(path), win=FakeWin32())
    assert (
        str(info.value) == f"{key} is for macOS and Linux only; on Windows use [limits]"
    )
    assert cfg.DEFAULT_LIMITS.idle_seconds == 120
    assert cfg.DEFAULT_LIMITS.per_tool_connections == 4


@pytest.mark.parametrize(
    "extra",
    [
        f"{PER_PROGRAM} = 9",
        f"{IDLE} = 29",
        f"{HAND} = 1201",
    ],
)
def test_a_refused_value_stops_start_and_check_with_no_partial_start(
    short_dir, monkeypatch, capsys, extra
):
    path = proxy_toml(short_dir, extra)
    events = start_in_process(monkeypatch, short_dir, path)
    assert cli.start() == 1
    assert ("launch",) not in events
    capsys.readouterr()
    assert cli.check() == 1
    assert "check: ok" not in capsys.readouterr().out


def pinned_rig(**limits) -> Rig:
    config = proxy_config(limits=cfg.ProxyLimits(**limits))
    return Rig(config=config)


def hold(rig, tool, count):
    for _ in range(count):
        assert rig.handler._slots.acquire(tool)


class NoBody:
    """A source that fails the test if anything reads the body."""

    def read(self, size: int, timeout: float) -> bytes:
        raise AssertionError("the body was read after a slot refusal")


def send_unread(rig, tool):
    sink = RecordingSink()
    rig.handler.handle(header(), px.Stream(NoBody()), sink, tool=tool, pid=1)
    return sink


def test_the_13th_connection_of_one_program_at_limit_12_is_limit_with_the_body_unread():
    rig = pinned_rig(connections=16, per_tool_connections=12)
    hold(rig, "tool", 12)
    sink = send_unread(rig, "tool")
    refused = {"ok": False, "code": "limit", "reason": "program-connections"}
    assert decode(sink.data)[0] == refused
    assert audit_of(rig).endswith("result=limit limit=program-connections session=-")
    assert rig.upstream.connects == []


def test_a_second_program_at_a_full_total_is_busy_with_the_total_named():
    rig = pinned_rig(connections=16, per_tool_connections=16)
    hold(rig, "tool", 16)
    sink = send_unread(rig, "other")
    refused = {"ok": False, "code": "busy", "reason": "broker-connections"}
    assert decode(sink.data)[0] == refused
    assert audit_of(rig).endswith("result=busy limit=broker-connections session=-")


def test_the_total_is_judged_before_the_program():
    rig = pinned_rig(connections=2, per_tool_connections=2)
    hold(rig, "tool", 2)
    sink = send_unread(rig, "tool")
    assert decode(sink.data)[0]["code"] == "busy"


def test_the_start_summary_shows_both_numbers_and_the_one_program_note(
    short_dir, capsys
):
    path = proxy_toml(short_dir, "max_proxy_connections = 16", f"{PER_PROGRAM} = 12")
    lines = summary_lines(capsys, cfg.load_config(str(path)))
    assert (
        "proxy connections: 16 at once (config), 12 per program (config); max 16 [above default]"
        in lines
    )
    assert "one program can hold every proxy connection" not in lines
    path = proxy_toml(short_dir, "max_proxy_connections = 16", f"{PER_PROGRAM} = 16")
    lines = summary_lines(capsys, cfg.load_config(str(path)))
    assert "one program can hold every proxy connection" in lines


def write_status(short_dir, monkeypatch, data):
    status = short_dir / "status"
    status.write_text(json.dumps(data))
    monkeypatch.setenv("KEYSTEWARD_STATUS", str(status))


def test_status_prints_the_per_program_number_and_the_idle_bound(
    short_dir, monkeypatch, capsys
):
    data: Dict[str, Any] = good_status()
    data["proxy_connections"] = {
        "limit": 16,
        "source": "config",
        "per_program": {"limit": 12, "source": "config"},
    }
    data["proxy_idle"] = {"limit": 600, "source": "config"}
    write_status(short_dir, monkeypatch, data)
    capsys.readouterr()
    assert cli.status() == 0
    lines = without_launcher_line(capsys.readouterr().out)
    assert lines[-2:] == [
        "proxy connections: 16 at once (config), 12 per program (config); max 16",
        "proxy idle: 600 seconds (config; max 900)",
    ]


def test_the_status_reader_accepts_what_a_valid_config_can_report(
    short_dir, monkeypatch, capsys
):
    # A total lowered below the default number per program, and an idle bound
    # lowered by `[limits]` under the key's floor, are both valid states.
    low_total = cfg.load_config(str(proxy_toml(short_dir, "max_proxy_connections = 2")))
    assert low_total.limits.per_tool_connections == 4 > low_total.limits.connections
    quick = cfg.load_config(
        str(proxy_toml(short_dir, "[limits]", "idle_seconds = 0.5"))
    )
    assert quick.limits.idle_seconds == 0.5
    # The status the daemon writes for each state is what the reader is given.
    from keysteward.daemon import status_budget

    spare = (krl.RateLimiter(), krl.hand_out_limiter())
    data: Dict[str, Any] = good_status()
    data["proxy_connections"] = status_budget(low_total, *spare)["proxy_connections"]
    data["proxy_idle"] = status_budget(quick, *spare)["proxy_idle"]
    assert data["proxy_idle"]["limit"] == 1
    write_status(short_dir, monkeypatch, data)
    capsys.readouterr()
    assert cli.status() == 0
    assert without_launcher_line(capsys.readouterr().out)[-2:] == [
        "proxy connections: 2 at once (config), 4 per program (default); max 16",
        "proxy idle: 1 seconds (default; max 900)",
    ]


@pytest.mark.parametrize(
    "edit",
    [
        lambda d: d["proxy_connections"].__setitem__("per_program", 12),
        lambda d: d["proxy_connections"].__setitem__(
            "per_program", {"limit": 0, "source": "config"}
        ),
        lambda d: d["proxy_connections"].__setitem__(
            "per_program", {"limit": 17, "source": "config"}
        ),
        lambda d: d["proxy_connections"].__setitem__(
            "per_program", {"limit": 4, "source": "env"}
        ),
        lambda d: d["proxy_connections"].__setitem__(
            "per_program", {"limit": 4, "source": "config", "x": 1}
        ),
        lambda d: d.__setitem__("proxy_idle", {"limit": 0, "source": "config"}),
        lambda d: d.__setitem__("proxy_idle", {"limit": 901, "source": "config"}),
        lambda d: d.__setitem__("proxy_idle", {"limit": 600.0, "source": "config"}),
        lambda d: d.__setitem__("proxy_idle", {"limit": 600, "source": "x"}),
        lambda d: d.__setitem__("proxy_idle", {"limit": 600}),
        lambda d: d.__setitem__("proxy_idle", "600"),
    ],
)
def test_a_hostile_new_status_field_makes_the_file_unreadable(
    short_dir, monkeypatch, capsys, edit
):
    data: Dict[str, Any] = good_status()
    data["proxy_connections"] = {
        "limit": 16,
        "source": "config",
        "per_program": {"limit": 12, "source": "config"},
    }
    data["proxy_idle"] = {"limit": 600, "source": "config"}
    edit(data)
    write_status(short_dir, monkeypatch, data)
    capsys.readouterr()
    assert cli.status() == 1
    assert capsys.readouterr().out.splitlines()[0] == (
        "stale: the status file is unreadable"
    )


# ------------------------------ T14.S: handlers ------------------------------


def test_the_handler_cap_is_the_proxy_ceiling_plus_eight():
    assert kserver.MAX_CONCURRENT_HANDLERS >= cfg.PROXY_CONNECTIONS_CEILING + 8
    assert kserver.MAX_CONCURRENT_HANDLERS == 24


def test_the_handler_cap_is_the_same_constant_on_the_mach_path():
    if sys.platform != "darwin":
        pytest.skip("macOS only")
    from keysteward import server_mach

    assert server_mach.MAX_CONCURRENT_HANDLERS == kserver.MAX_CONCURRENT_HANDLERS


class ByConnection:
    """Names the program of each connection from the order they arrive."""

    def __init__(self, names):
        self._names = list(names)
        self._lock = threading.Lock()

    def verify(self, conn):
        with self._lock:
            name = self._names.pop(0) if self._names else "other"
        return PeerVerdict(name, 4242, None)


class Held:
    """A server with proxy services alpha and beta, a hand-out service gamma, and
    programs that may ask for one kind each."""

    def __init__(self, directory, names):
        self.lines: List[str] = []
        self.upstream = FakeUpstream(FakeUpstreamResponse(200, [], [b"hello"]))
        table = loaded_table(SERVICES)
        config = proxy_config(
            services=SERVICES,
            limits=cfg.ProxyLimits(connections=16, per_tool_connections=16),
        )
        factory = lambda log: px.ProxyHandler(  # noqa: E731
            config,
            table,
            connector=self.upstream,
            log=log,
            stamp=lambda: "T",
            resolver=lambda host, port: ["93.184.216.34"],
        )
        self.path = str(directory / f"h{next(SOCKET_FOLDER)}" / "b.sock")
        self.server = kserver.Server(
            table,
            ByConnection(names),
            self.path,
            services=SERVICES,
            scopes={
                "tool": ("alpha", "beta"),
                "other": ("alpha", "beta"),
                "launcher": ("gamma",),
            },
            get_services=("gamma",),
            log=self.lines.append,
            elapsed=lambda: 0.0,
            max_seconds=3600.0,
            proxy_factory=factory,
        )
        self.server.acquire()
        self.server.bind()


def connect(held):
    """A connection; a full listen backlog is retried, not a failure."""
    for _ in range(100):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(10)
        try:
            sock.connect(held.path)
            return sock
        except ConnectionRefusedError:
            sock.close()
            time.sleep(0.05)
    raise AssertionError("the broker did not accept a connection")


def take_every_slot(held, sockets):
    """16 connections of one program, each waiting in its body phase."""
    for count in range(1, 17):
        sock = connect(held)
        sock.sendall(v2_line(body_len=10))
        sockets.append(sock)
        assert wait_for(
            lambda: held.server._proxy._slots._held.get("tool") == count, 10
        ), "the program did not take its slot"


def read_line(sock):
    data = b""
    while not data.endswith(b"\n"):
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


@pytest.mark.skipif(sys.platform == "win32", reason="Unix socket")
def test_a_program_holding_every_slot_does_not_starve_a_hand_out_read(short_dir):
    held = Held(short_dir, ["tool"] * 16 + ["launcher"])
    sockets: List[socket.socket] = []
    try:
        take_every_slot(held, sockets)
        # The hand-out read is served although 16 handlers are in the body phase.
        launcher = connect(held)
        sockets.append(launcher)
        launcher.sendall(b'{"v": 1, "service": "gamma"}\n')
        assert json.loads(read_line(launcher)) == {
            "ok": True,
            "value": SENTINEL + "-gamma",
        }
        # Another program's proxy request is refused busy, with the total named.
        other = connect(held)
        sockets.append(other)
        other.sendall(v2_line(body_len=10))
        refused = {"ok": False, "code": "busy", "reason": "broker-connections"}
        assert json.loads(read_line(other)) == refused
        assert wait_for(
            lambda: any(
                "result=busy limit=broker-connections" in line for line in held.lines
            ),
            5,
        )
    finally:
        for sock in sockets:
            sock.close()
        held.server.stop()


@pytest.mark.skipif(sys.platform == "win32", reason="Unix socket")
def test_eight_refused_connections_free_their_handlers_for_a_hand_out_read(short_dir):
    """A refusal is answered at once and its handler goes back when the client
    closes, so eight `busy` calls beside 16 slot holders do not keep a hand-out
    read out. The case where the eight are still open when the read arrives is
    the stated residual: the cap reserves no handler for any kind of connection."""
    held = Held(short_dir, ["tool"] * 16 + ["other"] * 8 + ["launcher"])
    sockets: List[socket.socket] = []
    try:
        take_every_slot(held, sockets)
        refused_answers: List[bytes] = []
        threads = []

        def refused_call():
            sock = connect(held)
            sockets.append(sock)
            sock.sendall(v2_line(body_len=10))
            refused_answers.append(read_line(sock))
            sock.close()

        for _ in range(8):
            thread = threading.Thread(target=refused_call, daemon=True)
            thread.start()
            threads.append(thread)
        for thread in threads:
            thread.join(10)
        assert [json.loads(a)["code"] for a in refused_answers] == ["busy"] * 8
        assert wait_for(
            lambda: sum(t.is_alive() for t in held.server._handlers) == 16, 10
        ), "a refused connection kept its handler after the client closed"
        launcher = connect(held)
        sockets.append(launcher)
        launcher.sendall(b'{"v": 1, "service": "gamma"}\n')
        assert json.loads(read_line(launcher))["ok"] is True
    finally:
        for sock in sockets:
            sock.close()
        held.server.stop()


# ------------------------------- T14.A: the audit -------------------------------


def run_one(rig, **kwargs):
    outcome, sink = rig.send(**kwargs)
    return outcome, sink, audit_of(rig)


def test_a_slot_refusal_reads_program_connections_and_holds_no_value():
    rig = pinned_rig(per_tool_connections=1)
    hold(rig, "tool", 1)
    _, _, line = run_one(rig, body=SENTINEL.encode())
    assert line.endswith("result=limit limit=program-connections session=-")
    assert SENTINEL not in line


def test_every_limit_refusal_names_one_bound_from_the_closed_list():
    seen = {}
    rig = pinned_rig(per_service_per_minute=1)
    rig.send()
    rig.lines.clear()
    seen["service-minute"] = run_one(rig)[2]
    rig = pinned_rig(per_hour=1)
    rig.send()
    rig.lines.clear()
    seen["hour"] = run_one(rig)[2]
    rig = pinned_rig(response_bytes=3)
    seen["response-size"] = run_one(rig)[2]
    clock = FakeClock()
    slow = FakeUpstreamResponse(
        200, [], [b"a", b"b"], on_read=lambda n: clock.advance(901)
    )
    rig = Rig(FakeUpstream(slow), config=proxy_config(), clock=clock)
    seen["total-time"] = run_one(rig)[2]
    for bound, line in seen.items():
        assert line.endswith(f"result=limit limit={bound} session=-"), (bound, line)
    assert set(seen) <= set(px.LIMIT_BOUNDS)


def test_an_answered_request_carries_no_limit_field():
    rig = Rig()
    assert " limit=" not in run_one(rig)[2]


def test_a_refusal_that_is_not_a_limit_carries_no_limit_field():
    rig = Rig()
    rig.send(header(service="gamma"))
    assert " limit=" not in audit_of(rig)


# ------------------------------- T14.I: idle bound -------------------------------


class Silent(FakeUpstreamResponse):
    """An answer whose next byte comes after a silence, on a fake clock.

    A silence longer than the wait the broker asked for raises the same error a
    socket timeout raises; a shorter one passes and the fake clock moves on.
    """

    def __init__(self, clock, gaps, **kwargs):
        super().__init__(200, [], [b"x"] * len(gaps), **kwargs)
        self._clock = clock
        self._gaps = list(gaps)
        self._allowed = 0.0

    def wait_at_most(self, seconds: float) -> None:
        super().wait_at_most(seconds)
        self._allowed = seconds

    def read(self, size: int) -> bytes:
        if not self._gaps:
            return b""
        gap = self._gaps.pop(0)
        if gap > self._allowed:
            self._clock.advance(self._allowed)
            raise TimeoutError()
        self._clock.advance(gap)
        return b"x"


def silent_rig(idle, gaps, total=900):
    clock = FakeClock()
    response = Silent(clock, gaps)
    upstream = FakeUpstream(response)
    limits = cfg.ProxyLimits(idle_seconds=idle, total_seconds=total)
    return Rig(upstream, config=proxy_config(limits=limits), clock=clock), response


def test_an_absent_key_means_120(short_dir):
    config = cfg.load_config(str(proxy_toml(short_dir)))
    assert config.limits.idle_seconds == 120
    assert config.proxy_idle_source == "default"
    assert cfg.DEFAULT_LIMITS.idle_seconds == 120


@pytest.mark.parametrize("value", [30, 120, 600, 900])
def test_the_idle_key_accepts_30_to_900_and_is_reported(short_dir, value):
    config = cfg.load_config(str(proxy_toml(short_dir, f"{IDLE} = {value}")))
    assert config.limits.idle_seconds == value
    assert config.proxy_idle_source == "config"
    from keysteward.daemon import status_budget

    data = status_budget(config, krl.RateLimiter(), krl.hand_out_limiter())
    assert data["proxy_idle"] == {"limit": value, "source": "config"}


@pytest.mark.parametrize("literal", ["29", "901", "0", '"600"', "600.0", "true", "-30"])
def test_a_bad_idle_value_is_refused_never_clamped(short_dir, literal):
    refused(proxy_toml(short_dir, f"{IDLE} = {literal}"), IDLE_MESSAGE)


def test_a_repeated_idle_key_is_refused(short_dir):
    path = proxy_toml(short_dir, f"{IDLE} = 60", f"{IDLE} = 90")
    with pytest.raises(BrokerError, match="is not valid TOML"):
        cfg.load_config(str(path))


def test_the_idle_key_beside_the_limits_table_is_refused(short_dir):
    path = proxy_toml(short_dir, f"{IDLE} = 600", "[limits]", "idle_seconds = 60")
    refused(
        path,
        f"{IDLE} and [limits] idle_seconds both set the idle limit; set one",
    )


def test_the_limits_table_alone_still_only_lowers_the_idle_bound(short_dir):
    lowered = proxy_toml(short_dir, "[limits]", "idle_seconds = 60")
    assert cfg.load_config(str(lowered)).limits.idle_seconds == 60
    raised = proxy_toml(short_dir, "[limits]", "idle_seconds = 600")
    with pytest.raises(BrokerError, match="can only be lowered"):
        cfg.load_config(str(raised))


def test_the_idle_key_is_ignored_from_an_environment_variable(short_dir, monkeypatch):
    for name in (
        "KEYSTEWARD_PROXY_IDLE_SECONDS",
        "KEYSTEWARD_IDLE_SECONDS",
    ):
        monkeypatch.setenv(name, "900")
    assert cfg.load_config(str(proxy_toml(short_dir))).limits.idle_seconds == 120


def test_a_v2_request_field_cannot_set_the_idle_bound():
    line = v2_line(body=b"{}", **{IDLE: 900})
    with pytest.raises(px.Malformed, match="wrong fields"):
        px.parse_request_header(line, cfg.DEFAULT_LIMITS, version=2)


def test_a_vendor_silent_for_130_seconds_is_served_with_the_key_at_600():
    rig, response = silent_rig(600, [130])
    outcome, sink, line = run_one(rig)
    assert outcome.result == "ok"
    assert set(response.waits) == {600}
    assert " limit=" not in line


def test_a_vendor_silent_for_130_seconds_is_cut_at_the_default_120():
    rig, _ = silent_rig(120, [130])
    outcome, _, line = run_one(rig)
    assert outcome.result == "limit"
    assert line.endswith("result=limit limit=idle session=-")


def test_a_vendor_silent_past_the_set_value_is_limit_idle_at_that_value():
    rig, response = silent_rig(600, [601])
    outcome, sink, line = run_one(rig)
    assert decode(sink.data)[2] == {"result": "limit"}
    assert line.endswith("result=limit limit=idle session=-")
    assert response.waits == [600]
    assert rig.clock.now == 1000.0 + 600


def test_the_connector_is_given_the_set_idle_bound_for_its_socket():
    seen = []

    class Recording(FakeUpstream):
        def __call__(self, proxy, address, limits):  # type: ignore[no-untyped-def]
            seen.append(limits.idle_seconds)
            return super().__call__(proxy, address, limits)

    limits = cfg.ProxyLimits(idle_seconds=600)
    rig = Rig(
        Recording(FakeUpstreamResponse(200, [], [b"a"])),
        config=proxy_config(limits=limits),
    )
    rig.send()
    assert seen == [600]


def test_a_streamed_answer_with_a_200_second_gap_passes_with_the_key_at_600():
    rig, response = silent_rig(600, [5, 200, 5])
    outcome, sink, _ = run_one(rig)
    head, body, trailer = decode(sink.data)
    assert (body, trailer) == (b"xxx", {"result": "ok"})
    assert response.waits[:3] == [600, 600, 600]


def frames(*chunks):
    data = b"".join(struct.pack(">I", len(c)) + c for c in chunks)
    return data + px.END_OF_BODY + b'{"result": "ok"}\n'


class GapSource:
    """Delivers bytes after a silence; a silence past the wait asked for is a timeout."""

    def __init__(self, data, gap):
        self._data = bytearray(data)
        self._gap = gap
        self.waits: List[float] = []

    def read(self, size: int, timeout: float) -> bytes:
        self.waits.append(timeout)
        if self._gap is not None:
            gap, self._gap = self._gap, None
            if gap > timeout:
                raise TimeoutError()
        take = bytes(self._data[:size])
        del self._data[:size]
        return take


def test_the_client_waits_for_a_200_second_gap_between_chunks():
    source = GapSource(frames(b"abc"), gap=200)
    closed = []
    chunks = list(client_request._chunks(lambda: closed.append(1), px.Stream(source)))
    assert chunks == [b"abc"]
    assert source.waits[0] == client_request.CHUNK_SECONDS
    assert client_request.CHUNK_SECONDS >= cfg.IDLE_CEILING


def test_the_client_chunk_wait_is_the_ceiling_plus_30():
    assert client_request.CHUNK_SECONDS == 930
    assert client_request.FIRST_BYTE_SECONDS == 930


def test_a_client_that_stalls_130_seconds_sending_its_body_is_malformed_at_600():
    clock = FakeClock()

    class Stalls:
        def __init__(self):
            self.waits = []

        def read(self, size, timeout):
            self.waits.append(timeout)
            if timeout < 130:
                clock.advance(timeout)
                raise TimeoutError()
            clock.advance(130)
            return b"{}"

    source = Stalls()
    limits = cfg.ProxyLimits(idle_seconds=600)
    rig = Rig(config=proxy_config(limits=limits), clock=clock)
    sink = RecordingSink()
    outcome = rig.handler.handle(
        header(body_len=2), px.Stream(source, clock), sink, tool="tool", pid=1
    )
    assert source.waits[0] == 120
    assert outcome.result == "malformed"
    assert rig.upstream.connects == []


@pytest.mark.parametrize("idle,expected", [(30, 30), (90, 90), (120, 120), (900, 120)])
def test_the_client_facing_stall_is_120_or_the_key_if_lower(idle, expected):
    assert cfg.ProxyLimits(idle_seconds=idle).client_idle_seconds == expected
    source = ScriptedSource(b"{}")
    rig = Rig(config=proxy_config(limits=cfg.ProxyLimits(idle_seconds=idle)))
    rig.handler.handle(
        header(body_len=2), px.Stream(source), RecordingSink(), tool="tool", pid=1
    )
    assert source.timeouts[0] == expected


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")
@pytest.mark.parametrize("idle,expected_ms", [(600, 120_000), (60, 60_000)])
def test_the_mach_answer_send_stops_at_120_or_the_key_if_lower(idle, expected_ms):
    from keysteward import server_mach

    stub = types.SimpleNamespace(
        _proxy=types.SimpleNamespace(limits=cfg.ProxyLimits(idle_seconds=idle))
    )
    sink = server_mach.MachServer._sink(stub, object())  # type: ignore[arg-type]
    assert sink._idle_ms == expected_ms


def test_a_call_that_reaches_901_seconds_in_total_is_limit_total_time_at_900():
    clock = FakeClock()
    response = FakeUpstreamResponse(
        200, [], [b"a", b"b"], on_read=lambda n: clock.advance(901)
    )
    limits = cfg.ProxyLimits(idle_seconds=900, total_seconds=900)
    rig = Rig(FakeUpstream(response), config=proxy_config(limits=limits), clock=clock)
    outcome, _, line = run_one(rig)
    assert outcome.result == "limit"
    assert line.endswith("result=limit limit=total-time session=-")


def test_the_start_line_prints_the_effective_idle_bound(short_dir, monkeypatch, capsys):
    path = proxy_toml(short_dir, f"{IDLE} = 600")
    events = start_in_process(monkeypatch, short_dir, path)
    assert cli.start() == 0
    assert (
        "out",
        "proxy idle: 600 seconds (config; max 900) [above default]",
    ) in events


def test_the_summary_prints_the_default_idle_bound(short_dir, capsys):
    lines = summary_lines(capsys, cfg.load_config(str(proxy_toml(short_dir))))
    assert "proxy idle: 120 seconds (default; max 900)" in lines


def test_the_daemon_status_file_carries_the_idle_bound(monkeypatch, short_dir):
    from test_read_limits import serve_in_process

    seen: Dict[str, Any] = {}

    def look() -> None:
        seen["file"] = json.loads((short_dir / "state" / "status").read_text())

    path = proxy_toml(
        short_dir, f"{IDLE} = 600", "max_proxy_connections = 16", f"{PER_PROGRAM} = 12"
    )
    code, _ = serve_in_process(monkeypatch, short_dir, path, [], after=look)
    assert code == 0
    assert seen["file"]["proxy_idle"] == {"limit": 600, "source": "config"}
    assert seen["file"]["proxy_connections"]["per_program"] == {
        "limit": 12,
        "source": "config",
    }
    assert SENTINEL not in json.dumps(seen["file"])


def test_only_the_upstream_waits_read_the_shared_idle_field():
    """The two client-facing stalls use their own bound; a mutant that reads the
    shared field there would be caught by the tests above, and this names the
    only call sites that may."""
    import re
    from pathlib import Path

    src = Path(cfg.__file__).parent
    hits = {}
    for name in ("proxy.py", "server_mach.py", "server.py", "client_request.py"):
        text = (src / name).read_text()
        hits[name] = len(re.findall(r"limits\.idle_seconds", text))
    assert hits == {
        "proxy.py": 2,  # the upstream silence timeout and the chunk wait
        "server_mach.py": 0,
        "server.py": 0,
        "client_request.py": 0,
    }
