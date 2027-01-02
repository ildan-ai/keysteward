"""The configurable proxy connection ceiling: the `max_proxy_connections` key,
the `busy` refusal at the total, the exit 11 of `request`, and the status line.

Every new name is reached at call time, so a missing name fails only the tests
that use it and the file still collects.
"""

import json
import socket
from typing import Any, Dict

import pytest

from keysteward import cli
from keysteward import config as cfg
from keysteward import proxy as px
from keysteward.errors import BrokerError
from test_broker import SENTINEL, SRC, write_config, write_config_text, write_tool
from test_proxy_admission import open_header_only, wait_for
from test_read_limits import (
    good_status,
    serve_in_process,
    start_in_process,
    unstamped,
    without_launcher_line,
)
from test_request_client import GOOD, run
from test_unix_proxy import ask_v2, v2_line
from test_win_config import BASE as WINDOWS_BASE
from test_win_proxy import decode, proxy_config
from transport import socket_transport_only

KEY = "max_proxy_connections"
CEILING = 16
MESSAGE = f"{KEY} must be a whole number from 1 to {CEILING}"
WINDOWS_MESSAGE = f"{KEY} is for macOS and Linux only; on Windows use [limits]"
BOTH_MESSAGE = (
    f"{KEY} and [limits] connections both set the proxy connection ceiling; set one"
)
BUSY = {"ok": False, "code": "busy"}


def proxy_toml(directory, *lines):
    """A valid config with one proxy service; `lines` are extra TOML lines put
    after the top-level `services` key, before the tables."""
    tool = write_tool(directory)
    text = 'services = ["alpha"]\n'
    if lines:
        text += "\n".join(lines) + "\n"
    text += (
        "[proxy.alpha]\n"
        'host = "api.example.com"\n'
        'header = "Authorization"\n'
        'value_format = "Bearer {key}"\n'
        f'[sanctioned.my-llm-cli]\npath = "{tool}"\nservices = ["alpha"]\n'
    )
    return write_config_text(directory, text)


def refused_with(path, message):
    with pytest.raises(BrokerError) as info:
        cfg.load_config(str(path))
    assert str(info.value) == message


# -------- 1. the default is unchanged --------


def test_a_config_without_the_key_keeps_the_built_in_ceiling(short_dir):
    config = cfg.load_config(str(proxy_toml(short_dir)))
    assert config.limits.connections == 8
    assert config.limits.per_tool_connections == 4
    assert config.proxy_connections_source == "default"


def test_a_get_config_without_the_key_keeps_the_source_default(short_dir):
    config = cfg.load_config(str(write_config(short_dir)))
    assert config.limits.connections == 8
    assert config.proxy_connections_source == "default"


# -------- 2. a valid value changes only the total --------


@pytest.mark.parametrize("value", [1, 2, 15, CEILING])
def test_a_valid_value_changes_the_total_and_nothing_else(short_dir, value):
    config = cfg.load_config(str(proxy_toml(short_dir, f"{KEY} = {value}")))
    assert config.limits.connections == value
    assert config.proxy_connections_source == "config"
    assert config.limits.per_tool_connections == 4
    assert config.max_reads_per_hour == 600
    assert config.max_reads_per_service_per_minute == 12
    assert config.limits.per_hour == 1200


# -------- 3. a wrong value is refused, never clamped --------


@pytest.mark.parametrize(
    "literal", ["0", "17", "-1", "-16", '"8"', "8.0", "16.0", "true", "1.5", "[]"]
)
def test_a_value_outside_the_range_or_type_is_refused(short_dir, literal):
    refused_with(proxy_toml(short_dir, f"{KEY} = {literal}"), MESSAGE)


def test_the_refusal_never_carries_the_value(short_dir):
    path = proxy_toml(short_dir, f'{KEY} = "{SENTINEL}"')
    with pytest.raises(BrokerError) as info:
        cfg.load_config(str(path))
    assert str(info.value) == MESSAGE
    assert SENTINEL not in str(info.value)


def test_a_key_set_twice_is_refused_at_load(short_dir):
    path = proxy_toml(short_dir, f"{KEY} = 4", f"{KEY} = 5")
    with pytest.raises(BrokerError, match="is not valid TOML"):
        cfg.load_config(str(path))


def test_setting_both_keys_is_refused_with_one_line_naming_both(short_dir):
    path = proxy_toml(short_dir, f"{KEY} = 12", "[limits]\nconnections = 6\n")
    refused_with(path, BOTH_MESSAGE)


def test_a_limits_table_without_connections_does_not_conflict(short_dir):
    path = proxy_toml(short_dir, f"{KEY} = 12", "[limits]", "per_hour = 600")
    config = cfg.load_config(str(path))
    assert config.limits.connections == 12
    assert config.limits.per_hour == 600


# -------- 4. Windows refuses the key --------


def test_the_key_is_refused_on_windows(tmp_path, monkeypatch):
    from winfakes import FakeWin32

    monkeypatch.setattr(cfg, "PLATFORM", "win32")
    win = FakeWin32()
    path = tmp_path / "config.toml"
    path.write_text(WINDOWS_BASE.replace("user_sid", f"{KEY} = 12\nuser_sid", 1))
    with pytest.raises(BrokerError) as info:
        cfg.load_config(str(path), win=win)
    assert str(info.value) == WINDOWS_MESSAGE


def test_the_key_is_in_the_known_config_keys():
    assert KEY in cfg.CONFIG_KEYS


# -------- 5. nothing outside the config file can set or raise it --------


def test_no_environment_variable_changes_the_ceiling(short_dir, monkeypatch):
    monkeypatch.setenv("KEYSTEWARD_MAX_PROXY_CONNECTIONS", "16")
    monkeypatch.setenv("KEYSTEWARD_PROXY_CONNECTIONS", "16")
    config = cfg.load_config(str(proxy_toml(short_dir)))
    assert config.limits.connections == 8


def test_a_v2_request_field_cannot_raise_the_ceiling():
    line = v2_line(body=b"{}", **{KEY: 16})
    with pytest.raises(px.Malformed, match="wrong fields"):
        px.parse_request_header(line, cfg.DEFAULT_LIMITS, version=2)


@socket_transport_only
def test_a_v2_request_carrying_the_field_is_refused_malformed(make):
    setup = make()
    raw = ask_v2(setup, body=b"{}", **{KEY: 16})
    head, _, _ = decode(raw)
    assert head == {"ok": False, "code": "malformed"}


# -------- 6. the ceiling is fixed in code once --------


def test_the_ceiling_is_defined_once_in_config():
    assert cfg.PROXY_CONNECTIONS_CEILING == CEILING
    sources = "\n".join(path.read_text() for path in SRC.glob("*.py"))
    assert sources.count("PROXY_CONNECTIONS_CEILING =") == 1


# -------- 7. slots: busy at the total, limit at the per-tool cap --------


def test_a_full_total_is_busy_and_the_total_check_wins():
    slots = px.Slots(2, 1)
    assert slots.try_acquire("a") is None
    assert slots.try_acquire("b") is None
    assert slots.try_acquire("a") == "busy"
    assert slots.acquire("a") is False
    assert slots.try_acquire("b") == "busy"


def test_only_the_per_tool_cap_hit_is_limit():
    slots = px.Slots(8, 1)
    assert slots.try_acquire("a") is None
    assert slots.try_acquire("a") == "limit"
    assert slots.try_acquire("b") is None


def test_acquire_keeps_its_bool_semantics():
    slots = px.Slots(8, 4)
    held = [slots.acquire("a") for _ in range(5)]
    assert held == [True] * 4 + [False]
    slots.release("a")
    assert slots.acquire("a") is True


@socket_transport_only
def test_a_connection_over_the_total_ceiling_is_busy_with_its_body_unread(make):
    limits = cfg.ProxyLimits(connections=2)
    setup = make(
        config=proxy_config(services=("alpha", "beta", "gamma"), limits=limits)
    )
    sockets = []
    try:
        for _ in range(2):
            open_header_only(setup, sockets)
        assert wait_for(
            lambda: sum(setup.server._proxy._slots._held.values()) == 2, 5
        ), "the first two connections did not take the two slots"
        # The third declares a body of 10 bytes and never sends it: a refusal
        # with busy proves the slot was taken before the body was read, since
        # a body read first would end malformed.
        third = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        third.settimeout(10)
        third.connect(setup.path)
        sockets.append(third)
        third.sendall(v2_line(body_len=10))
        data = b""
        while not data.endswith(b"\n"):
            chunk = third.recv(4096)
            if not chunk:
                break
            data += chunk
        assert json.loads(data) == {**BUSY, "reason": "broker-connections"}
        assert wait_for(
            lambda: any("result=busy" in line for line in setup.lines), 5
        ), "no audit line recorded the busy refusal"
    finally:
        for sock in sockets:
            sock.close()


@socket_transport_only
def test_the_default_ceiling_still_refuses_the_fifth_tool_connection_as_limit(make):
    setup = make()
    sockets = []
    try:
        for _ in range(4):
            open_header_only(setup, sockets)

        def four_held() -> bool:
            return setup.server._proxy._slots._held.get("tool") == 4

        assert wait_for(four_held, 5)
        open_header_only(setup, sockets)
        sockets[-1].settimeout(3)
        data = b""
        try:
            while not data.endswith(b"\n"):
                chunk = sockets[-1].recv(4096)
                if not chunk:
                    break
                data += chunk
        except socket.timeout:
            pass
        named = {"ok": False, "code": "limit", "reason": "program-connections"}
        assert json.loads(data.split(b"\n", 1)[0]) == named
    finally:
        for sock in sockets:
            sock.close()


def test_busy_is_in_the_closed_code_list_at_the_end():
    assert px.WINDOWS_CODES[-1] == "busy"


# -------- 8. the request client exits 11 on a busy answer --------


@socket_transport_only
def test_a_busy_answer_exits_eleven_with_the_frozen_line(short_dir, monkeypatch):
    got = run(GOOD, monkeypatch, short_dir, answer=b'{"ok": false, "code": "busy"}\n')
    assert got.code == 11
    assert got.err == "keysteward refused the request (busy)\n"


@socket_transport_only
@pytest.mark.parametrize("code", ["not-loaded", "expired"])
def test_a_no_usable_key_answer_exits_twelve(short_dir, monkeypatch, code):
    got = run(
        GOOD,
        monkeypatch,
        short_dir,
        answer=b'{"ok": false, "code": "' + code.encode() + b'"}\n',
    )
    assert got.code == 12
    assert "holds no usable key" in got.err
    assert "refused the request" not in got.err


@socket_transport_only
@pytest.mark.parametrize("code", ["limit", "reflected", "busy"])
def test_any_other_refusal_code_exits_eleven(short_dir, monkeypatch, code):
    got = run(
        GOOD,
        monkeypatch,
        short_dir,
        answer=b'{"ok": false, "code": "' + code.encode() + b'"}\n',
    )
    assert got.code == 11
    assert got.err == f"keysteward refused the request ({code})\n"


@socket_transport_only
def test_the_not_running_hint_exits_ten(short_dir, monkeypatch):
    got = run(GOOD, monkeypatch, short_dir, stub=False)
    assert got.code == 10
    assert "not running" in got.err


# -------- 9. status: the ceiling and its source --------


def write_status(short_dir, monkeypatch, data):
    status = short_dir / "status"
    status.write_text(json.dumps(data))
    monkeypatch.setenv("KEYSTEWARD_STATUS", str(status))


def test_status_prints_the_ceiling_and_its_source(short_dir, monkeypatch, capsys):
    data: Dict[str, Any] = good_status()
    data["proxy_connections"] = {"limit": 12, "source": "config"}
    write_status(short_dir, monkeypatch, data)
    capsys.readouterr()
    assert cli.status() == 0
    lines = without_launcher_line(capsys.readouterr().out)
    assert lines[-1] == "proxy connections: 12 at once (config, max 16)"


def test_status_prints_the_default_source(short_dir, monkeypatch, capsys):
    data: Dict[str, Any] = good_status()
    data["proxy_connections"] = {"limit": 8, "source": "default"}
    write_status(short_dir, monkeypatch, data)
    capsys.readouterr()
    assert cli.status() == 0
    lines = without_launcher_line(capsys.readouterr().out)
    assert lines[-1] == "proxy connections: 8 at once (default, max 16)"


def test_status_prints_nothing_extra_when_the_field_is_absent(
    short_dir, monkeypatch, capsys
):
    write_status(short_dir, monkeypatch, good_status())
    capsys.readouterr()
    assert cli.status() == 0
    out = capsys.readouterr().out
    assert "proxy connections" not in out


def ceiling_field(**field):
    """An edit that sets the whole proxy_connections field to these keys."""

    def edit(data: Dict[str, Any]) -> None:
        data["proxy_connections"] = field

    return edit


HOSTILE_FIELDS = [
    ceiling_field(limit=True, source="config"),
    ceiling_field(limit=12.0, source="config"),
    ceiling_field(limit=0, source="config"),
    ceiling_field(limit=17, source="config"),
    ceiling_field(limit=-1, source="config"),
    ceiling_field(limit=12, source="env"),
    ceiling_field(limit=12, source=5),
    ceiling_field(limit=12),
    ceiling_field(source="config"),
    ceiling_field(limit=12, source="config", extra=1),
    lambda data: data.__setitem__("proxy_connections", [12, "config"]),
    lambda data: data.__setitem__("proxy_connections", "12"),
    lambda data: data.__setitem__("proxy_connections", None),
]


@pytest.mark.parametrize("edit", HOSTILE_FIELDS, ids=range(len(HOSTILE_FIELDS)))
def test_a_hostile_ceiling_field_makes_the_status_file_unreadable(
    short_dir, monkeypatch, capsys, edit
):
    data: Dict[str, Any] = good_status()
    edit(data)
    write_status(short_dir, monkeypatch, data)
    capsys.readouterr()
    assert cli.status() == 1
    out = capsys.readouterr().out
    assert out.splitlines()[0] == "stale: the status file is unreadable"
    assert "proxy connections" not in out


# -------- 10. start prints the ceiling before the approval --------


def test_start_prints_a_configured_ceiling_next_to_the_limits_line(
    short_dir, monkeypatch
):
    config = proxy_toml(short_dir, f"{KEY} = 12")
    events = start_in_process(monkeypatch, short_dir, config)
    assert cli.start() == 0
    assert (
        "out",
        "proxy connections: 12 at once (config), 4 per program (default); max 16 [above default]",
    ) in events
    assert events.index(
        (
            "out",
            "proxy connections: 12 at once (config), 4 per program (default); max 16 [above default]",
        )
    ) < events.index(("launch",))


def test_start_prints_the_default_ceiling(short_dir, monkeypatch):
    config = proxy_toml(short_dir)
    events = start_in_process(monkeypatch, short_dir, config)
    assert cli.start() == 0
    assert (
        "out",
        "proxy connections: 8 at once (default), 4 per program (default); max 16",
    ) in events


def test_start_prints_no_proxy_line_without_proxies(short_dir, monkeypatch):
    config = write_config(short_dir)
    events = start_in_process(monkeypatch, short_dir, config)
    assert cli.start() == 0
    assert not any(e[0] == "out" and "proxy connections" in e[1] for e in events)


# -------- 11. the daemon log line and the status file --------


def test_the_daemon_log_line_names_the_ceiling(monkeypatch, short_dir, capsys):
    config = proxy_toml(short_dir, f"{KEY} = 12")
    code, _ = serve_in_process(monkeypatch, short_dir, config, [])
    assert code == 0
    logged = [
        text
        for text in unstamped(capsys.readouterr().err).splitlines()
        if text.startswith("keysteward: limits ")
    ]
    assert logged == [
        "keysteward: limits reads_per_hour=600 "
        "reads_per_service_per_minute=12 source=default,default "
        "proxy_connections=12"
    ]


def test_the_daemon_logs_the_default_ceiling(monkeypatch, short_dir, capsys):
    config = proxy_toml(short_dir)
    code, _ = serve_in_process(monkeypatch, short_dir, config, [])
    assert code == 0
    logged = [
        text
        for text in unstamped(capsys.readouterr().err).splitlines()
        if text.startswith("keysteward: limits ")
    ]
    assert logged[0].endswith("proxy_connections=8")


def test_the_status_file_carries_the_ceiling_and_no_value(monkeypatch, short_dir):
    seen: Dict[str, Any] = {}

    def look() -> None:
        seen["file"] = json.loads((short_dir / "state" / "status").read_text())

    config = proxy_toml(short_dir, f"{KEY} = 12")
    code, _ = serve_in_process(monkeypatch, short_dir, config, [], after=look)
    assert code == 0
    assert seen["file"]["proxy_connections"] == {
        "limit": 12,
        "source": "config",
        "per_program": {"limit": 4, "source": "default"},
    }
    assert SENTINEL not in json.dumps(seen["file"])


def test_a_config_without_proxies_writes_no_ceiling_field(monkeypatch, short_dir):
    seen: Dict[str, Any] = {}

    def look() -> None:
        seen["file"] = json.loads((short_dir / "state" / "status").read_text())

    config = write_config(short_dir)
    code, _ = serve_in_process(monkeypatch, short_dir, config, [], after=look)
    assert code == 0
    assert "proxy_connections" not in seen["file"]
