"""The reference client and the command line on Windows."""

import json
import re
import struct
import sys
from typing import Dict, Iterable, Optional

import pytest

from keysteward import cli, client
from keysteward import cli_windows as cliw
from keysteward import client_windows as cw
from keysteward import config as cfg
from keysteward import proxy as px
from keysteward import service_windows as sw
from keysteward.errors import BrokerError
from keysteward.winapi import service_sid
from test_win_peer import TOOL
from test_win_proxy import KEY
from winfakes import (
    EVERYONE_SID,
    USER_SID,
    FakeClientPipe,
    FakeClock,
    FakeWin32,
)


@pytest.fixture(autouse=True)
def windows_platform(monkeypatch):
    monkeypatch.setattr(cfg, "PLATFORM", "win32")
    # These tests may run inside an agent session, which would refuse every start.
    for name in ("KEY_BROKER_SOCKET", "KEY_BROKER_CONFIG", "CLAUDECODE", "OPENCODE"):
        monkeypatch.delenv(name, raising=False)
    # No config file on this host: the default pipe name applies.
    monkeypatch.setattr(
        cfg, "config_path", lambda argument=None: "/nonexistent/config.toml"
    )


def answer(
    status: int = 200,
    headers: Optional[Dict[str, str]] = None,
    chunks: Iterable[bytes] = (b"hello",),
    result: str = "ok",
) -> bytes:
    head = {"ok": True, "status": status, "headers": headers or {}, "stream": True}
    body = b"".join(struct.pack(">I", len(c)) + c for c in chunks)
    return (
        json.dumps(head).encode()
        + b"\n"
        + body
        + struct.pack(">I", 0)
        + json.dumps({"result": result}).encode()
        + b"\n"
    )


def verb(args):
    """Runs a Windows verb through its handler.

    The command line refuses every verb that talks to the service in this release, so
    these tests call the handlers, which hold the code the Windows release re-enables.
    """
    handlers = {
        "start": cliw._start,
        "stop": cliw._stop,
        "status": cliw._status,
    }
    if args[0] in handlers and len(args) == 1:
        return handlers[args[0]](None)
    if args[0] == "request":
        return cliw._request(args[1:], None)
    return cli.main(args)


def machine(pipe: FakeClientPipe) -> FakeWin32:
    win = FakeWin32()
    win.client = pipe
    return win


# ------------------------------- the request -------------------------------


def test_a_request_is_sent_in_the_documented_shape_and_the_answer_comes_back():
    pipe = FakeClientPipe(answer(201, {"X-Id": "7"}, [b"he", b"llo"]))
    win = machine(pipe)
    reply = cw.request(
        "alpha",
        "POST",
        "/v1/things",
        {"Content-Type": "application/json"},
        b"{}",
        win=win,
    )
    assert win.opened == [r"\\.\pipe\keysteward"]
    line, _, body = bytes(pipe.sent).partition(b"\n")
    assert json.loads(line) == {
        "v": 1,
        "op": "request",
        "service": "alpha",
        "method": "POST",
        "path": "/v1/things",
        "headers": {"Content-Type": "application/json"},
        "body_len": 2,
    }
    assert body == b"{}"
    assert (reply.status, reply.headers) == (201, {"X-Id": "7"})
    assert list(reply.chunks) == [b"he", b"llo"]
    assert pipe.closed


def test_a_client_names_a_service_and_a_path_and_never_a_host_or_a_credential():
    pipe = FakeClientPipe(answer())
    cw.request("alpha", "GET", "/x", win=machine(pipe))
    sent = json.loads(bytes(pipe.sent).split(b"\n")[0])
    assert set(sent) == {"v", "op", "service", "method", "path", "headers", "body_len"}


def test_a_client_refuses_to_send_to_a_pipe_whose_server_is_not_the_service():
    pipe = FakeClientPipe(answer(), owner=USER_SID)
    with pytest.raises(cw.RequestError, match="not served by the keysteward service"):
        cw.request("alpha", "POST", "/x", {}, b"body", win=machine(pipe))
    assert bytes(pipe.sent) == b""
    assert pipe.closed


@pytest.mark.parametrize("owner", [EVERYONE_SID, "S-1-5-18", ""])
def test_only_the_service_sid_passes_the_server_check(owner):
    pipe = FakeClientPipe(answer(), owner=owner or EVERYONE_SID)
    with pytest.raises(cw.RequestError):
        cw.request("alpha", "GET", "/x", win=machine(pipe))
    assert bytes(pipe.sent) == b""


def test_the_service_sid_is_derived_from_the_service_name():
    assert FakeClientPipe(b"").owner == service_sid("keysteward")


def test_no_service_listening_is_the_start_hint():
    win = FakeWin32()
    win.open_error = OSError(2, "no pipe")
    with pytest.raises(cw.RequestError, match="start it in a terminal"):
        cw.request("alpha", "GET", "/x", win=win)


@pytest.mark.parametrize(
    "code, fragment",
    [
        ("peer-refused", "refused the request (peer-refused)"),
        ("unknown-service", "refused the request (unknown-service)"),
        ("limit", "refused the request (limit)"),
        ("reflected", "refused the request (reflected)"),
        ("upstream-tls", "refused the request (upstream-tls)"),
        ("not-loaded", "holds no usable key (not-loaded)"),
        ("expired", "holds no usable key (expired)"),
    ],
)
def test_a_code_is_one_line_naming_it(code, fragment):
    pipe = FakeClientPipe(json.dumps({"ok": False, "code": code}).encode() + b"\n")
    with pytest.raises(cw.RequestError, match=re.escape(fragment)) as caught:
        cw.request("alpha", "GET", "/x", win=machine(pipe))
    assert caught.value.code == code


def test_a_code_outside_the_closed_list_is_an_unreadable_answer():
    pipe = FakeClientPipe(b'{"ok": false, "code": "surprise"}\n')
    with pytest.raises(cw.RequestError, match="unreadable"):
        cw.request("alpha", "GET", "/x", win=machine(pipe))


@pytest.mark.parametrize("status", [99, 600, True, "200", None])
def test_a_status_outside_the_http_range_is_an_unreadable_answer(status):
    line = json.dumps({"ok": True, "status": status, "headers": {}, "stream": True})
    pipe = FakeClientPipe(line.encode() + b"\n")
    with pytest.raises(cw.RequestError, match="unreadable"):
        cw.request("alpha", "GET", "/x", win=machine(pipe))


def test_a_stream_that_ends_in_an_error_raises_after_the_chunks_it_delivered():
    pipe = FakeClientPipe(answer(chunks=[b"a", b"b"], result="reflected"))
    reply = cw.request("alpha", "GET", "/x", win=machine(pipe))
    got = []
    with pytest.raises(
        cw.RequestError, match="ended the answer \\(reflected\\)"
    ) as caught:
        for chunk in reply.chunks:
            got.append(chunk)
    assert got == [b"a", b"b"] and caught.value.code == "reflected"
    assert pipe.closed


def test_a_stream_cut_off_before_its_end_is_an_error_not_a_short_body():
    cut = answer(chunks=[b"abc"])[: -(len(b'{"result": "ok"}\n') + 4)]
    pipe = FakeClientPipe(cut)
    reply = cw.request("alpha", "GET", "/x", win=machine(pipe))
    with pytest.raises(cw.RequestError, match="unreadable"):
        list(reply.chunks)


# ------------------ T18: a hostile answer, within stated bounds ---------------


def hostile_heads():
    long_line = b"x" * (px.MAX_HEADER_LINE * 4) + b"\n"
    return {
        "oversize line": long_line,
        "no line feed": b"y" * px.MAX_HEADER_LINE,
        "nested a thousand deep": b'{"ok": true, "a": '
        + b"[" * 1000
        + b"]" * 1000
        + b"}\n",
        "33 headers": json.dumps(
            {"ok": True, "status": 200, "headers": {f"h{i}": "v" for i in range(33)}}
        ).encode()
        + b"\n",
        "long name": json.dumps(
            {"ok": True, "status": 200, "headers": {"n" * 65: "v"}}
        ).encode()
        + b"\n",
        "long value": json.dumps(
            {"ok": True, "status": 200, "headers": {"n": "v" * 8193}}
        ).encode()
        + b"\n",
        "not json": b"{{{\n",
    }


@pytest.mark.parametrize("name", list(hostile_heads()))
def test_a_hostile_answer_header_is_refused_within_the_bounds(name):
    pipe = FakeClientPipe(hostile_heads()[name])
    with pytest.raises(cw.RequestError, match="unreadable answer"):
        cw.request("alpha", "GET", "/x", win=machine(pipe))
    assert pipe.source.bytes_asked <= px.MAX_HEADER_LINE
    assert pipe.closed


def test_an_answer_header_sent_a_byte_at_a_time_is_cut_off_at_the_bound(monkeypatch):
    clock = FakeClock()
    pipe = FakeClientPipe(
        json.dumps({"ok": True, "status": 200, "headers": {}}).encode() + b"\n",
        clock=clock,
        drip=True,
        seconds_per_read=1.0,
    )
    original = px.Stream.__init__

    def with_clock(self, source, clock_=clock):
        original(self, source, clock_)

    monkeypatch.setattr(px.Stream, "__init__", with_clock)
    with pytest.raises(cw.RequestError, match="too slowly"):
        cw.request("alpha", "GET", "/x", win=machine(pipe))


def test_a_chunk_length_prefix_over_the_response_limit_is_refused_unread():
    limit = cfg.DEFAULT_LIMITS.response_bytes
    head = json.dumps({"ok": True, "status": 200, "headers": {}}).encode() + b"\n"
    pipe = FakeClientPipe(head + struct.pack(">I", limit + 1) + b"x" * 100)
    reply = cw.request("alpha", "GET", "/x", win=machine(pipe))
    with pytest.raises(cw.RequestError, match="longer than the response limit"):
        list(reply.chunks)


def test_chunks_that_add_up_past_the_response_limit_are_refused(monkeypatch):
    monkeypatch.setattr(cw, "DEFAULT_LIMITS", cfg.ProxyLimits(response_bytes=10))
    pipe = FakeClientPipe(answer(chunks=[b"123456", b"789012"]))
    reply = cw.request("alpha", "GET", "/x", win=machine(pipe))
    with pytest.raises(cw.RequestError, match="longer than the response limit"):
        list(reply.chunks)


# --------------------------- get is refused (W17) ----------------------------


def test_get_on_windows_exits_15_with_one_line_naming_the_proxy(capsys):
    win = FakeWin32()
    assert cli.main(["get", "alpha"]) == 15
    out, err = capsys.readouterr()
    assert out == ""
    assert err.strip() == client.PROXY_ONLY
    assert "keysteward.client.request" in err
    assert win.opened == []


def test_the_windows_start_hint_names_the_only_program_the_service_accepts():
    # The service takes load and stop only from the installed `keysteward` entry,
    # so a hint naming key-broker-start sends the user to a refusal.
    assert "keysteward start" in cw.START_HINT
    assert "key-broker-start" not in cw.START_HINT


def test_a_running_service_with_no_key_is_not_reported_as_not_running():
    answer = json.dumps({"ok": False, "code": "not-loaded"}).encode() + b"\n"
    with pytest.raises(cw.RequestError) as caught:
        cw.request("alpha", "GET", "/x", win=machine(FakeClientPipe(answer)))
    assert "not running" not in str(caught.value)
    assert "keysteward start" in str(caught.value)


def test_the_stable_get_name_refuses_the_same_way(capsys):
    assert client.main(["alpha"], prog="key-broker-get") == 15
    assert capsys.readouterr().err.strip() == client.PROXY_ONLY


def test_get_with_the_wrong_arguments_is_still_a_usage_error(capsys):
    assert client.main([], prog="keysteward get") == 2


@pytest.mark.skipif(
    sys.platform != "darwin",
    reason="the macOS client path is the Mach service; see tests/test_mach_client.py",
)
def test_get_on_the_other_systems_exits_ten_with_no_broker(monkeypatch, capsys):
    monkeypatch.setattr(cfg, "PLATFORM", "darwin")
    monkeypatch.setenv("KEY_BROKER_SOCKET", "/nonexistent/sock")
    monkeypatch.setattr("sys.stdout.isatty", lambda: False, raising=False)
    assert client.main(["alpha"]) == 10
    assert client.START_HINT in capsys.readouterr().err


# ---------------------------- the pipe name override --------------------------


def test_a_pipe_override_in_the_environment_must_be_inside_the_pipe_folder(monkeypatch):
    monkeypatch.setenv("KEY_BROKER_SOCKET", r"\\.\pipe\other")
    assert client.socket_path() == r"\\.\pipe\other"
    monkeypatch.setenv("KEY_BROKER_SOCKET", r"C:\elsewhere\sock")
    with pytest.raises(BrokerError, match="pipe name inside"):
        client.socket_path()


# ------------------------------ the command line ------------------------------


def run_cli(monkeypatch, pipe, args, capsys):
    win = machine(pipe)
    monkeypatch.setattr(cw, "real_win32", lambda: win)
    monkeypatch.setattr("keysteward.cli_windows.real_win32", lambda: win)
    code = verb(args)
    out, err = capsys.readouterr()
    return code, out, err, win


def test_the_request_verb_prints_the_body_and_the_status_line(
    monkeypatch, capsysbinary
):
    pipe = FakeClientPipe(answer(200, {}, [b"BODY"]))
    win = machine(pipe)
    monkeypatch.setattr(cw, "real_win32", lambda: win)
    code = verb(["request", "alpha", "GET", "/x"])
    out, err = capsysbinary.readouterr()
    assert (code, out) == (0, b"BODY")
    assert b"status 200" in err


@pytest.mark.parametrize("name", list(hostile_heads()))
def test_a_hostile_answer_makes_the_command_exit_non_zero_with_no_traceback(
    monkeypatch, capsys, name
):
    code, out, err, _ = run_cli(
        monkeypatch,
        FakeClientPipe(hostile_heads()[name]),
        ["request", "alpha", "GET", "/x"],
        capsys,
    )
    assert code == 1 and out == ""
    assert "Traceback" not in err
    assert len(err.strip().splitlines()) == 1


def test_a_chunk_over_the_limit_makes_the_command_exit_non_zero_with_no_traceback(
    monkeypatch, capsys
):
    head = json.dumps({"ok": True, "status": 200, "headers": {}}).encode() + b"\n"
    pipe = FakeClientPipe(head + struct.pack(">I", 2**31))
    code, out, err, _ = run_cli(
        monkeypatch, pipe, ["request", "alpha", "GET", "/x"], capsys
    )
    assert code == 1 and "Traceback" not in err


def test_the_request_verb_takes_headers_and_a_body_file(monkeypatch, capsys, tmp_path):
    body = tmp_path / "body.json"
    body.write_bytes(b'{"a": 1}')
    pipe = FakeClientPipe(answer())
    code, _, _, _ = run_cli(
        monkeypatch,
        pipe,
        [
            "request",
            "alpha",
            "POST",
            "/x",
            "--header",
            "Content-Type: application/json",
            "--body-file",
            str(body),
        ],
        capsys,
    )
    assert code == 0
    line, _, sent = bytes(pipe.sent).partition(b"\n")
    assert json.loads(line)["headers"] == {"Content-Type": "application/json"}
    assert sent == b'{"a": 1}'


@pytest.mark.parametrize(
    "args",
    [
        ["request"],
        ["request", "alpha", "GET"],
        ["request", "alpha", "GET", "/x", "--header", "nocolon"],
        ["request", "alpha", "GET", "/x", "--body-file", "/nonexistent/file"],
        ["service"],
        ["service", "bogus"],
    ],
)
def test_a_malformed_command_is_a_usage_line_and_exit_2(monkeypatch, capsys, args):
    code, _, err, win = run_cli(monkeypatch, FakeClientPipe(b""), args, capsys)
    assert code == 2 and "usage:" in err
    assert win.opened == []


def test_the_windows_usage_lists_the_verbs_and_the_other_systems_do_not(
    monkeypatch, capsys
):
    cli.main(["--help"])
    windows = capsys.readouterr().out
    assert "request" in windows and "service" in windows
    monkeypatch.setattr(cfg, "PLATFORM", "darwin")
    cli.main(["--help"])
    other = capsys.readouterr().out
    assert "service" not in other and "request" in other
    assert cli.main(["service"]) == 2


# ------------------------------ start, stop, status --------------------------

CONFIG_TEXT = f"""
services = ["alpha"]
user_sid = "{USER_SID}"
[sanctioned.tool]
path = '{TOOL}'
services = ["alpha"]
[proxy.alpha]
host = "api.example.com"
header = "Authorization"
value_format = "Bearer {{key}}"
"""


@pytest.fixture
def config_file(tmp_path, monkeypatch):
    path = tmp_path / "config.toml"
    path.write_text(CONFIG_TEXT)
    monkeypatch.setattr(cfg, "config_path", lambda argument=None: str(path))
    return path


def control_answer(**fields) -> bytes:
    return json.dumps({"ok": True, **fields}).encode() + b"\n"


def test_start_prints_what_it_will_trust_before_the_approval_and_asks_the_service_to_load(
    monkeypatch, capsys, config_file
):
    pipe = FakeClientPipe(control_answer(state="loaded"))
    code, out, err, _ = run_cli(monkeypatch, pipe, ["start"], capsys)
    assert code == 0
    assert out.index("sanctioned tools this start will serve") < out.index(
        "approve the"
    )
    assert f"tool: {TOOL}" in out
    assert json.loads(bytes(pipe.sent)) == {"v": 1, "op": "load"}


@pytest.mark.parametrize("marker", ["CLAUDECODE", "OPENCODE"])
def test_start_is_refused_inside_an_agent_session_and_asks_nothing(
    monkeypatch, capsys, config_file, marker
):
    monkeypatch.setenv(marker, "1")
    code, _, err, win = run_cli(monkeypatch, FakeClientPipe(b""), ["start"], capsys)
    assert code == 1 and "operator's act" in err
    assert win.opened == []


def test_start_is_refused_for_a_marker_the_config_adds(
    monkeypatch, capsys, config_file
):
    config_file.write_text(
        CONFIG_TEXT.replace(
            "[sanctioned.tool]",
            'agent_env_markers = ["MY_AGENT"]\n[sanctioned.tool]',
        )
    )
    monkeypatch.setenv("MY_AGENT", "1")
    code, _, err, win = run_cli(monkeypatch, FakeClientPipe(b""), ["start"], capsys)
    assert code == 1 and "operator's act" in err
    assert win.opened == []


def test_start_with_a_bad_config_says_why_and_asks_nothing(
    monkeypatch, capsys, config_file
):
    config_file.write_text("services = []\n")
    code, _, err, win = run_cli(monkeypatch, FakeClientPipe(b""), ["start"], capsys)
    assert code == 1 and "key-broker:" in err
    assert win.opened == []


def test_start_reports_the_reason_when_the_service_cannot_load(
    monkeypatch, capsys, config_file
):
    reply = {"ok": False, "code": "not-loaded", "reason": "no signer pin is recorded"}
    pipe = FakeClientPipe(json.dumps(reply).encode() + b"\n")
    code, _, err, _ = run_cli(monkeypatch, pipe, ["start"], capsys)
    assert code == 1 and "no signer pin is recorded" in err


def test_stop_is_refused_in_an_agent_session_and_otherwise_asks_the_service(
    monkeypatch, capsys
):
    monkeypatch.setenv("CLAUDECODE", "1")
    code, _, err, win = run_cli(monkeypatch, FakeClientPipe(b""), ["stop"], capsys)
    assert code == 1 and win.opened == []
    monkeypatch.delenv("CLAUDECODE")
    pipe = FakeClientPipe(control_answer(state="idle"))
    code, out, _, _ = run_cli(monkeypatch, pipe, ["stop"], capsys)
    assert code == 0 and "wiped" in out
    assert json.loads(bytes(pipe.sent)) == {"v": 1, "op": "stop"}


def test_status_exit_codes_are_0_serving_1_idle_and_2_not_running(monkeypatch, capsys):
    loaded = control_answer(state="loaded", seconds_left=60, services=["alpha"])
    code, out, _, _ = run_cli(monkeypatch, FakeClientPipe(loaded), ["status"], capsys)
    assert code == 0 and "serving alpha" in out
    idle = control_answer(state="idle", seconds_left=0, services=[])
    code, out, _, _ = run_cli(monkeypatch, FakeClientPipe(idle), ["status"], capsys)
    assert code == 1 and cw.LOAD_HINT in out
    win = FakeWin32()
    win.open_error = OSError(2, "no pipe")
    monkeypatch.setattr(cw, "real_win32", lambda: win)
    monkeypatch.setattr("keysteward.cli_windows.real_win32", lambda: win)
    code = verb(["status"])
    assert code == 2 and cw.START_HINT in capsys.readouterr().err


def test_no_output_of_any_verb_holds_a_value(monkeypatch, capsys, config_file):
    texts = []
    for verb, reply in (
        ("start", control_answer(state="loaded")),
        ("status", control_answer(state="loaded", seconds_left=1, services=["alpha"])),
        ("stop", control_answer(state="idle")),
    ):
        code, out, err, _ = run_cli(monkeypatch, FakeClientPipe(reply), [verb], capsys)
        texts.append(out + err)
    assert all(KEY not in text for text in texts)


# ----------------------------- the operator's acts ---------------------------


def installer_env(tmp_path, monkeypatch):
    folder = tmp_path / "keysteward"
    folder.mkdir()
    (folder / "config.toml").write_text(CONFIG_TEXT)
    monkeypatch.setattr(cfg, "install_dir", lambda: str(folder))
    monkeypatch.setattr(
        cfg, "config_path", lambda argument=None: str(folder / "config.toml")
    )
    monkeypatch.setattr(cfg, "state_dir", lambda: str(folder / "state"))
    # The install acts are tested as they run on a build that measured Windows.
    monkeypatch.setattr(cfg, "MEASURED_PLATFORMS", frozenset({"win32"}))
    return folder


def test_install_secures_the_folders_creates_the_service_and_waits_for_it(
    tmp_path, monkeypatch
):
    folder = installer_env(tmp_path, monkeypatch)
    win = FakeWin32()
    notes = sw.install(win, python="C:\\Python\\python.exe", sleep=lambda s: None)
    assert win.services["keysteward"] == (
        '"C:\\Python\\python.exe" -I -m keysteward.service_windows',
        "NT SERVICE\\keysteward",
    )
    assert win.started == ["keysteward"]
    config_dir, state_dir = win.secured
    assert config_dir[0] == str(folder)
    assert set(config_dir[1]) == {"S-1-5-18", "S-1-5-32-544"}
    assert USER_SID in config_dir[2] and service_sid() in config_dir[2]
    assert service_sid() in state_dir[1] and state_dir[2] == (USER_SID,)
    assert any("NT SERVICE" in note for note in notes)


def test_install_refuses_on_a_platform_that_is_not_measured_and_creates_nothing(
    tmp_path, monkeypatch
):
    installer_env(tmp_path, monkeypatch)
    monkeypatch.setattr(cfg, "MEASURED_PLATFORMS", frozenset({"darwin", "linux"}))
    win = FakeWin32()
    with pytest.raises(BrokerError, match="service install refused.*serves nobody"):
        sw.install(win, python="C:\\Python\\python.exe", sleep=lambda s: None)
    assert win.services == {} and win.started == [] and win.secured == []


def test_the_shipped_build_refuses_service_install():
    assert "win32" not in cfg.MEASURED_PLATFORMS
    win = FakeWin32()
    with pytest.raises(BrokerError, match="service install refused.*serves nobody"):
        sw.install(win, python="C:\\Python\\python.exe")
    assert win.services == {} and win.started == []


def test_the_service_command_line_is_isolated_and_names_the_interpreter_by_full_path():
    command = sw.service_command("C:\\Program Files\\Python\\python.exe")
    assert command.startswith('"C:\\Program Files\\Python\\python.exe" -I -m ')
    assert "PYTHONPATH" not in command


def test_install_refuses_when_the_service_exists(tmp_path, monkeypatch):
    installer_env(tmp_path, monkeypatch)
    win = FakeWin32()
    win.services["keysteward"] = ("x", "y")
    with pytest.raises(BrokerError, match="already installed"):
        sw.install(win, python="C:\\Python\\python.exe")
    assert win.started == []


def test_install_refuses_a_config_a_user_could_have_written(tmp_path, monkeypatch):
    folder = installer_env(tmp_path, monkeypatch)
    win = FakeWin32()
    win.writers[str(folder / "config.toml")] = frozenset({"S-1-5-18", USER_SID})
    with pytest.raises(BrokerError, match="the config.*can be changed by"):
        sw.install(win, python="C:\\Python\\python.exe")
    assert win.services == {}


def test_install_refuses_a_user_profile_interpreter(tmp_path, monkeypatch):
    installer_env(tmp_path, monkeypatch)
    win = FakeWin32()
    win.writers["C:\\Users\\u\\venv\\Scripts\\python.exe"] = frozenset({USER_SID})
    with pytest.raises(BrokerError, match="the interpreter.*can be changed by"):
        sw.install(
            win, python="C:\\Users\\u\\venv\\Scripts\\python.exe", exists=lambda p: True
        )
    assert win.services == {}


def test_a_service_that_does_not_stay_running_is_removed_and_the_reason_pointed_to(
    tmp_path, monkeypatch
):
    installer_env(tmp_path, monkeypatch)
    win = FakeWin32()
    win.state_after_start = "stopped"
    with pytest.raises(BrokerError, match="was removed"):
        sw.install(win, python="C:\\Python\\python.exe", sleep=lambda s: None)
    assert win.services == {} and win.removed == ["keysteward"]


def test_uninstall_leaves_no_service_and_no_folder(tmp_path, monkeypatch):
    folder = installer_env(tmp_path, monkeypatch)
    win = FakeWin32()
    win.services["keysteward"] = ("x", "y")
    (folder / "state").mkdir()
    notes = sw.uninstall(win)
    assert win.services == {} and not folder.exists()
    assert any("removed the service" in n for n in notes)


def test_uninstall_does_not_follow_a_link_to_another_folder(tmp_path, monkeypatch):
    real = tmp_path / "precious"
    real.mkdir()
    (real / "keep.txt").write_text("keep")
    link = tmp_path / "keysteward"
    try:
        link.symlink_to(real)
    except OSError:
        pytest.skip("this account cannot make a symbolic link")
    monkeypatch.setattr(cfg, "install_dir", lambda: str(link))
    sw.uninstall(FakeWin32())
    assert (real / "keep.txt").read_text() == "keep"


def test_uninstall_with_nothing_installed_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(cfg, "install_dir", lambda: str(tmp_path / "absent"))
    assert sw.uninstall(FakeWin32()) == ["nothing to remove"]


def test_pin_read_prints_the_subject_identity_oid_and_root_key_hash():
    from keysteward.winapi import SignerFacts

    win = FakeWin32()
    win.signers["C:\\op.exe"] = SignerFacts(
        True,
        "CN=Agilebits",
        "ab" * 32,
        frozenset({"1.3.6.1.4.1.311.97.456.789"}),
        "cd" * 32,
    )
    assert sw.pin_read(win, "C:\\op.exe") == [
        "signature valid: yes",
        "subject: CN=Agilebits",
        "identity key usage: 1.3.6.1.4.1.311.97.456.789",
        "root public key sha256: " + "cd" * 32,
        "signer public key sha256: " + "ab" * 32,
    ]


def test_pin_read_shows_none_when_there_are_no_identity_ekus():
    from keysteward.winapi import SignerFacts

    win = FakeWin32()
    win.signers["C:\\op.exe"] = SignerFacts(False, "CN=Other", "ab" * 32)
    assert sw.pin_read(win, "C:\\op.exe") == [
        "signature valid: no",
        "subject: CN=Other",
        "identity key usage: none",
        "root public key sha256: ",
        "signer public key sha256: " + "ab" * 32,
    ]


def test_the_service_verbs_through_the_command_line(monkeypatch, capsys, tmp_path):
    installer_env(tmp_path, monkeypatch)
    win = FakeWin32()
    monkeypatch.setattr("keysteward.cli_windows.real_win32", lambda: win)
    assert cli.main(["service", "pin-read", "C:\\op.exe"]) == 0
    assert "root public key sha256" in capsys.readouterr().out
    assert cli.main(["service", "uninstall"]) == 0
    win.services["keysteward"] = ("x", "y")
    assert cli.main(["service", "install"]) == 1  # already installed
    assert "already installed" in capsys.readouterr().err


def test_the_installed_entry_is_the_scripts_folder_of_the_interpreter(monkeypatch):
    monkeypatch.setattr("sysconfig.get_path", lambda name: "C:\\Python\\Scripts")
    assert sw.entry_paths() == ("C:\\Python\\Scripts\\keysteward.exe",)
