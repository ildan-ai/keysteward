"""The proxy's call rate as two settings, and the session budgets a raised rate needs.

Each value is read only from the trusted config file and is a fail-closed refusal:
a wrong value is refused at `start` and by `check`, never clamped.
"""

import json
from typing import Any, Dict

import pytest

from grant_support import AGENT, SHELL, TOOL, World, make_grants, proc
from keysteward import cli, daemon
from keysteward import config as cfg
from keysteward import proxy as px
from keysteward import ratelimit as krl
from keysteward.errors import BrokerError
from test_proxy_connections import proxy_toml
from test_read_limits import (
    Backend,
    good_status,
    serve_in_process,
    start_in_process,
    unstamped,
    without_launcher_line,
)
from test_win_config import BASE as WINDOWS_BASE
from test_win_config import load as load_windows
from test_win_config import windows  # noqa: F401
from test_win_proxy import Rig, header, request
from winfakes import FakeClock, RecordingSink, ScriptedSource

HOUR = "proxy_max_per_hour"
MINUTE = "proxy_max_per_minute"
SESSION = "session_max_per_hour"
NONE = "no_session_max_per_hour"
HOUR_MESSAGE = f"{HOUR} must be a whole number from 1 to 12000"
MINUTE_MESSAGE = f"{MINUTE} must be a whole number from 1 to 600"
NEEDS = "a proxy rate above the default (1200 an hour, 60 a minute) also needs "
HOME = [f"{HOUR} = 3000", f"{MINUTE} = 180", f"{SESSION} = 1000", f"{NONE} = 200"]


def load(directory, *lines):
    return cfg.load_config(str(proxy_toml(directory, *lines)))


def refusal(directory, *lines) -> str:
    with pytest.raises(BrokerError) as info:
        load(directory, *lines)
    return str(info.value)


def budgets(session=600, none=200):
    return [f"{SESSION} = {session}", f"{NONE} = {none}"]


def rate_of(config):
    return config.limits.per_hour, config.limits.per_service_per_minute


def rig_for(config, clock=None):
    """A handler on a fake clock, its limiter still the one it built from `config`."""
    rig = Rig(config=config, clock=clock or FakeClock())
    rig.handler._rate._now = rig.clock
    return rig


def call(rig, grant=None, service="alpha"):
    """One proxied call; the bound that refused it, or None when it was served."""
    outcome = rig.handler.handle(
        header(service=service),
        px.Stream(ScriptedSource(b"{}"), rig.clock),
        RecordingSink(),
        tool="tool",
        pid=77,
        grant=grant,
    )
    if outcome.result == "ok":
        return None
    assert outcome.result == "limit"
    assert rig.lines[-1].split(" limit=")[1].split()[0] == outcome.bound
    return outcome.bound


def spread(rig, calls, grant=None):
    """`calls` served calls, spaced so that no minute bound is met."""
    for _ in range(calls):
        rig.clock.advance(0.4)
        assert call(rig, grant) is None


# ------------------------------ the keys ------------------------------


@pytest.mark.parametrize("value", [1, 1200, 12000])
def test_the_hour_key_accepts_one_to_the_ceiling(short_dir, value):
    config = load(short_dir, f"{HOUR} = {value}", *budgets(session=1))
    assert rate_of(config) == (value, 60)


@pytest.mark.parametrize("value", [1, 60, 600])
def test_the_minute_key_accepts_one_to_the_ceiling(short_dir, value):
    config = load(short_dir, f"{MINUTE} = {value}", *budgets())
    assert rate_of(config) == (1200, value)


BAD = ["0", "-1", '"100"', "100.0", "true", "false", "[100]"]


@pytest.mark.parametrize(
    "key, literal, message",
    [(HOUR, x, HOUR_MESSAGE) for x in [*BAD, "12001"]]
    + [(MINUTE, x, MINUTE_MESSAGE) for x in [*BAD, "601"]],
)
def test_a_wrong_value_stops_check_start_and_the_daemon_before_any_backend_call(
    short_dir, monkeypatch, capsys, key, literal, message
):
    path = proxy_toml(short_dir, f"{key} = {literal}", *budgets())
    events = start_in_process(monkeypatch, short_dir, path)
    for verb in (["check"], ["start"]):
        events.clear()
        assert cli.main(verb) == 1
        assert ("err", f"keysteward: {message}") in events
        assert ("launch",) not in events
    backend = Backend(monkeypatch)
    capsys.readouterr()
    assert daemon.main(["--config", str(path)]) == 2
    assert unstamped(capsys.readouterr().err) == f"keysteward: {message}\n"
    assert backend.calls == []


@pytest.mark.parametrize("key", [HOUR, MINUTE])
def test_a_repeated_key_is_refused(short_dir, key):
    said = refusal(short_dir, f"{key} = 30", f"{key} = 30")
    assert said.endswith("is not valid TOML")


def test_no_environment_variable_sets_the_rate(short_dir, monkeypatch):
    for name in (HOUR, MINUTE, HOUR.upper(), MINUTE.upper()):
        monkeypatch.setenv(name, "5")
        monkeypatch.setenv(f"KEYSTEWARD_{name.upper()}", "5")
    assert rate_of(load(short_dir)) == (1200, 60)


@pytest.mark.parametrize("key", [HOUR, MINUTE])
def test_no_request_sets_the_rate(short_dir, key):
    config = load(short_dir)
    with pytest.raises(px.Malformed, match="the header line has the wrong fields"):
        px.parse_request_header(request(**{key: 4800}), config.limits)


@pytest.mark.parametrize(
    "key, field, unit",
    [
        (HOUR, "per_hour", "calls an hour"),
        (MINUTE, "per_service_per_minute", "calls a minute"),
    ],
)
def test_the_key_and_its_limits_field_together_are_refused(short_dir, key, field, unit):
    said = refusal(short_dir, f"{key} = 30", "[limits]", f"{field} = 30")
    assert said == f"{key} and [limits] {field} both set the proxy's {unit}; set one"


@pytest.mark.parametrize("key", [HOUR, MINUTE])
def test_windows_refuses_each_key_by_name(tmp_path, windows, key):  # noqa: F811
    with pytest.raises(BrokerError) as info:
        load_windows(tmp_path, f"{key} = 30\n{WINDOWS_BASE}", windows)
    assert str(info.value) == (
        f"{key} is not accepted on Windows; no session budget can hold there"
    )


# ------------------------------ the defaults ------------------------------


def test_with_both_absent_the_hour_ends_at_1200(short_dir):
    rig = rig_for(load(short_dir))
    for _ in range(1200):
        rig.clock.advance(1.5)
        assert call(rig) is None
    assert call(rig) == "hour"


def test_with_both_absent_a_service_minute_ends_at_60(short_dir):
    rig = rig_for(load(short_dir))
    for _ in range(60):
        assert call(rig) is None
    assert call(rig) == "service-minute"


# ------------------------------ a raised rate ------------------------------


def test_at_the_raised_numbers_the_3001st_and_the_181st_are_refused(short_dir):
    config = load(short_dir, *HOME)
    rig = rig_for(config)
    spread(rig, 3000)
    assert call(rig) == "hour"
    rig = rig_for(config)
    for _ in range(180):
        assert call(rig) is None
    assert call(rig) == "service-minute"


def test_one_session_stops_at_its_cap_while_another_is_served(short_dir):
    config = load(short_dir, *HOME)
    clock = FakeClock()
    world = World(
        proc(100, 1, AGENT),
        proc(101, 100, SHELL),
        proc(102, 101, TOOL),
        proc(200, 1, AGENT, started=(9, 0)),
        proc(202, 200, TOOL),
    )
    grants = make_grants(
        world,
        [],
        session_cap=config.session_max_per_hour,
        none_cap=config.no_session_max_per_hour,
        now=clock,
    )
    first = grants.place(world.verdict(102, 102), "tool")
    second = grants.place(world.verdict(202, 202), "tool")
    assert first.label != second.label
    rig = rig_for(config, clock)
    spread(rig, 1000, first)
    assert call(rig, first) == "session-hour"
    assert call(rig, second) is None


# ------------------------------ the budget rule ------------------------------


@pytest.mark.parametrize("raised", [f"{HOUR} = 1201", f"{MINUTE} = 61"])
@pytest.mark.parametrize(
    "present, missing",
    [
        ([], f"{SESSION} and {NONE}"),
        ([f"{SESSION} = 100"], NONE),
        ([f"{NONE} = 100"], SESSION),
    ],
)
def test_a_raised_rate_needs_both_session_keys(short_dir, raised, present, missing):
    assert refusal(short_dir, raised, *present) == NEEDS + missing


def test_a_lowered_rate_needs_no_budget(short_dir):
    assert rate_of(load(short_dir, f"{HOUR} = 100", f"{MINUTE} = 5")) == (100, 5)


# ------------------------------ the half rule ------------------------------


def over_half(half):
    return (
        f"{SESSION} must be at most {half}, half of the proxy's calls an hour, "
        "when the proxy rate is above the default"
    )


@pytest.mark.parametrize(
    "raised, half",
    [(f"{HOUR} = 2000", 1000), (f"{HOUR} = 1201", 600), (f"{MINUTE} = 61", 600)],
)
def test_a_session_cap_of_half_the_hour_passes_and_one_above_is_refused(
    short_dir, raised, half
):
    assert load(short_dir, raised, *budgets(half)).session_max_per_hour == half
    assert refusal(short_dir, raised, *budgets(half + 1)) == over_half(half)


def test_the_half_is_of_the_hour_a_limits_table_lowers(short_dir):
    said = refusal(
        short_dir, f"{MINUTE} = 61", *budgets(251), "[limits]", "per_hour = 500"
    )
    assert said == over_half(250)


def test_check_and_start_refuse_a_cap_above_half(short_dir, monkeypatch):
    path = proxy_toml(short_dir, f"{HOUR} = 2000", *budgets(1001))
    events = start_in_process(monkeypatch, short_dir, path)
    for verb in (["check"], ["start"]):
        events.clear()
        assert cli.main(verb) == 1
        assert ("err", f"keysteward: {over_half(1000)}") in events
        assert ("launch",) not in events


def test_with_nothing_raised_a_session_cap_of_1200_passes(short_dir):
    assert load(short_dir, *budgets(1200)).session_max_per_hour == 1200
    assert load(short_dir, f"{HOUR} = 1200", *budgets(1200)).limits.per_hour == 1200


# ------------------------------ shown ------------------------------

SHOWN = [
    ([], 1200, 60),
    (HOME, 3000, 180),
]


def rate_line(hour, minute):
    return (
        f"proxy rate: {hour} calls an hour, {minute} a minute per service; "
        "max 12000 and 600" + (" [above default]" if hour > 1200 or minute > 60 else "")
    )


@pytest.mark.parametrize("lines, hour, minute", SHOWN)
def test_start_prints_both_numbers_before_the_launch(
    short_dir, monkeypatch, lines, hour, minute
):
    events = start_in_process(monkeypatch, short_dir, proxy_toml(short_dir, *lines))
    assert cli.start() == 0
    shown = ("out", rate_line(hour, minute))
    assert events.index(shown) < events.index(("launch",))


@pytest.mark.parametrize("lines, hour, minute", SHOWN)
def test_the_daemon_logs_both_numbers(
    short_dir, monkeypatch, capsys, lines, hour, minute
):
    code, _ = serve_in_process(
        monkeypatch, short_dir, proxy_toml(short_dir, *lines), []
    )
    assert code == 0
    assert (
        f"keysteward: proxy rate calls_per_hour={hour} "
        f"calls_per_service_per_minute={minute}"
    ) in unstamped(capsys.readouterr().err).splitlines()


def write_status(short_dir, monkeypatch, rate: Any) -> None:
    data: Dict[str, Any] = good_status()
    data["proxy_rate"] = rate
    status = short_dir / "status"
    status.write_text(json.dumps(data))
    monkeypatch.setenv("KEYSTEWARD_STATUS", str(status))


@pytest.mark.parametrize("lines, hour, minute", SHOWN)
def test_status_prints_both_numbers(
    short_dir, monkeypatch, capsys, lines, hour, minute
):
    written = daemon.status_budget(
        load(short_dir, *lines), krl.RateLimiter(), krl.hand_out_limiter()
    )
    write_status(short_dir, monkeypatch, written["proxy_rate"])
    capsys.readouterr()
    assert cli.status() == 0
    assert without_launcher_line(capsys.readouterr().out)[-1] == rate_line(hour, minute)


@pytest.mark.parametrize(
    "rate",
    [
        {"hour": 12001, "service_minute": 60},
        {"hour": 1200, "service_minute": 601},
        {"hour": 0, "service_minute": 60},
        {"hour": True, "service_minute": 60},
        {"hour": 1200},
        {"hour": 1200, "service_minute": 60, "more": 1},
        [1200, 60],
    ],
)
def test_status_refuses_a_rate_no_config_could_give(
    short_dir, monkeypatch, capsys, rate
):
    write_status(short_dir, monkeypatch, rate)
    capsys.readouterr()
    assert cli.status() == 1
    assert "stale: the status file is unreadable" in capsys.readouterr().out
