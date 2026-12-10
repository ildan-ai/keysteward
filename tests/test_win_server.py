"""The Windows service end to end on a fake of the Win32 seam: pipe, peer check, load, proxy."""

import json
import threading
import time
from typing import List, Optional

import pytest

from keysteward import config as cfg
from keysteward import proxy as px
from keysteward import service_windows as sw
from keysteward.errors import BrokerError
from test_win_peer import ENTRY, INTERP, TOOL, facts
from test_win_proxy import decode, proxy_config
from winfakes import (
    SENTINEL,
    USER_SID,
    FakeClock,
    FakePipeConnection,
    FakeUpstream,
    FakeUpstreamResponse,
    FakeWin32,
)

STAND_IN = {sw.STAND_IN_ENV: SENTINEL}


@pytest.fixture(autouse=True)
def windows_platform(monkeypatch):
    monkeypatch.setattr(cfg, "PLATFORM", "win32")
    monkeypatch.delenv("KEY_BROKER_SOCKET", raising=False)
    monkeypatch.delenv("KEY_BROKER_CONFIG", raising=False)


KEY = f"{SENTINEL}-alpha"


def request_bytes(body: bytes = b"{}", **changes) -> bytes:
    header = {
        "v": 1,
        "op": "request",
        "service": "alpha",
        "method": "POST",
        "path": "/v1/things",
        "headers": {"Content-Type": "application/json"},
        "body_len": len(body),
    }
    header.update(changes)
    return json.dumps(header).encode() + b"\n" + body


def control_bytes(verb: str) -> bytes:
    return json.dumps({"v": 1, "op": verb}).encode() + b"\n"


class Service:
    def __init__(
        self,
        *,
        environ=None,
        upstream: Optional[FakeUpstream] = None,
        measured=frozenset({"win32"}),
        max_hours=14,
    ) -> None:
        self.win = FakeWin32()
        self.win.processes[10] = facts()
        self.lines: List[str] = []
        self.clock = FakeClock()
        config = proxy_config(
            sanctioned={"example": TOOL},
            scopes={"example": ("alpha", "beta")},
            max_seconds=max_hours * 3600.0,
        )
        self.upstream = upstream or FakeUpstream(
            FakeUpstreamResponse(200, [("Content-Type", "text/plain")], [b"hello"])
        )
        self.server, self.table = sw.build(
            self.win,
            config,
            environ=STAND_IN if environ is None else environ,
            audit=self.lines.append,
            measured=measured,
            entries=(ENTRY,),
            elapsed=self.clock,
            connector=self.upstream,
            resolver=lambda host, port: ["93.184.216.34"],
        )

    def start(self) -> "Service":
        self.server.bind()
        return self

    def stop(self) -> None:
        self.server.stop()

    def talk(self, data: bytes, pid: int = 10) -> FakePipeConnection:
        conn = FakePipeConnection(pid=pid, incoming=data)
        self.win.listener.push(conn)
        deadline = time.monotonic() + 5
        while not conn.closed:
            assert time.monotonic() < deadline, "the service did not finish the request"
            time.sleep(0.002)
        return conn

    def as_entry(self) -> None:
        self.win.processes[10] = facts(
            image=INTERP, command=f'"{INTERP}" "{ENTRY}" start'
        )

    def as_tool(self) -> None:
        self.win.processes[10] = facts()


@pytest.fixture
def service():
    made: List[Service] = []

    def make(**kwargs) -> Service:
        item = Service(**kwargs).start()
        made.append(item)
        return item

    yield make
    for item in made:
        item.stop()


def answer(conn: FakePipeConnection) -> dict:
    return json.loads(bytes(conn.written).split(b"\n", 1)[0])


def load(svc: Service) -> dict:
    svc.as_entry()
    reply = answer(svc.talk(control_bytes("load")))
    svc.as_tool()
    return reply


# ---------------------------------- the pipe --------------------------------


def test_the_pipe_is_created_for_the_one_configured_user(service):
    svc = service()
    assert svc.win.created_pipes == [(r"\\.\pipe\keysteward", USER_SID)]


def test_a_user_process_that_took_the_pipe_name_makes_the_start_fail_loudly():
    win = FakeWin32()
    win.pipe_taken = True
    server, _ = sw.build(
        win,
        proxy_config(
            sanctioned={"example": TOOL}, scopes={"example": ("alpha", "beta")}
        ),
        environ=STAND_IN,
        audit=lambda line: None,
        measured=frozenset({"win32"}),
        entries=(ENTRY,),
    )
    with pytest.raises(
        BrokerError, match="cannot create the pipe .* as its first instance"
    ):
        server.bind()


# ------------------------------- get is refused ------------------------------


def test_a_raw_get_is_proxy_only_and_no_value_appears_anywhere(service):
    svc = service()
    load(svc)
    conn = svc.talk(b'{"v": 1, "service": "alpha"}\n')
    assert answer(conn) == {"ok": False, "code": "proxy-only"}
    everything = bytes(conn.written) + "\n".join(svc.lines).encode()
    assert SENTINEL.encode() not in everything


def test_a_get_is_proxy_only_before_any_load_and_from_any_peer(service):
    svc = service()
    svc.win.processes[10] = facts(image=r"C:\Anything\else.exe")
    assert answer(svc.talk(b'{"v": 1, "service": "alpha"}\n'))["code"] == "proxy-only"


# ---------------------------- a hostile header line ---------------------------

HOSTILE = [
    ("oversize", b"x" * (px.MAX_HEADER_LINE * 3) + b"\n"),
    ("no line feed", b"y" * 200),
    ("nested", b'{"v": 1, "a": ' + b"[" * 1000 + b"]" * 1000 + b"}\n"),
    ("33 headers", request_bytes(headers={f"h{i}": "v" for i in range(33)})),
    ("long name", request_bytes(headers={"n" * 65: "v"})),
    ("long value", request_bytes(headers={"n": "v" * 8193})),
    ("body_len over", request_bytes(body_len=cfg.DEFAULT_LIMITS.request_bytes + 1)),
    ("not json", b"{{{\n"),
    ("empty", b"\n"),
]


@pytest.mark.parametrize("line", [h[1] for h in HOSTILE], ids=[h[0] for h in HOSTILE])
def test_a_hostile_header_line_is_malformed_and_the_next_request_is_answered(
    service, line
):
    svc = service()
    load(svc)
    assert answer(svc.talk(line)) == {"ok": False, "code": "malformed"}
    assert answer(svc.talk(request_bytes()))["ok"] is True
    assert svc.upstream.connects  # the next one reached the upstream


def test_an_oversize_line_is_not_read_past_the_cap(service):
    svc = service()
    conn = FakePipeConnection(incoming=b"x" * (px.MAX_HEADER_LINE * 50))
    svc.win.listener.push(conn)
    deadline = time.monotonic() + 5
    while not conn.closed:
        assert time.monotonic() < deadline
        time.sleep(0.002)
    consumed = px.MAX_HEADER_LINE * 50 - len(conn._incoming)
    assert consumed <= px.MAX_HEADER_LINE


def test_a_sender_that_goes_quiet_is_cut_off_and_answered(service):
    svc = service()
    conn = FakePipeConnection(incoming=b'{"v": 1')

    def stall(reads):
        if reads > 1:
            raise TimeoutError()

    conn.read_delay = stall
    svc.win.listener.push(conn)
    deadline = time.monotonic() + 5
    while not conn.closed:
        assert time.monotonic() < deadline
        time.sleep(0.002)
    assert answer(conn)["code"] == "malformed"


# --------------------------------- the peer check ---------------------------


def test_a_program_that_is_not_sanctioned_is_peer_refused_and_makes_no_connection(
    service,
):
    svc = service()
    load(svc)
    svc.win.processes[10] = facts(image=r"C:\Users\u\agent.exe")
    assert answer(svc.talk(request_bytes()))["code"] == "peer-refused"
    assert svc.upstream.connects == []


def test_a_sanctioned_parent_does_not_admit_an_unsanctioned_child(service):
    svc = service()
    load(svc)
    svc.win.processes[20] = facts(pid=20, image=TOOL)
    svc.win.processes[10] = facts(pid=10, ppid=20, image=r"C:\Users\u\agent.exe")
    assert answer(svc.talk(request_bytes()))["code"] == "peer-refused"
    assert svc.upstream.connects == []


def test_a_client_that_cannot_be_impersonated_is_refused(service):
    svc = service()
    load(svc)
    conn = FakePipeConnection(pid=10, incoming=request_bytes())
    conn.impersonate_error = OSError(1368, "identification level")
    svc.win.listener.push(conn)
    deadline = time.monotonic() + 5
    while not conn.closed:
        assert time.monotonic() < deadline
        time.sleep(0.002)
    assert answer(conn)["code"] == "peer-refused"
    assert svc.upstream.connects == []


def test_an_unmeasured_platform_serves_nobody_and_says_why(service):
    svc = service(measured=frozenset({"darwin"}))
    assert any("serving nobody" in line for line in svc.lines)
    svc.as_entry()
    assert answer(svc.talk(control_bytes("load")))["code"] == "peer-refused"
    assert answer(svc.talk(request_bytes()))["code"] == "peer-refused"
    assert svc.upstream.connects == []


def test_the_shipped_default_is_that_windows_is_not_yet_measured():
    assert "win32" not in cfg.MEASURED_PLATFORMS


# ---------------------------- load, stop and the cap --------------------------


def test_a_service_that_is_not_loaded_says_not_loaded(service):
    svc = service()
    assert answer(svc.talk(request_bytes()))["code"] == "not-loaded"
    assert svc.upstream.connects == []


def test_load_from_the_installed_entry_holds_the_keys_and_a_request_is_served(service):
    svc = service()
    assert load(svc) == {"ok": True, "state": "loaded"}
    conn = svc.talk(request_bytes())
    head, body, trailer = decode(bytes(conn.written))
    assert head["status"] == 200 and body == b"hello"
    sent = svc.upstream.sent[0]
    assert dict(sent[2])["Authorization"] == f"Bearer {KEY}"


def test_a_second_load_is_already_loaded_with_no_second_read(service):
    svc = service()
    load(svc)
    svc.table.load("alpha", b"changed")
    assert load(svc) == {"ok": True, "state": "already-loaded"}
    assert svc.table.get("alpha") == "changed"


def test_load_is_refused_from_a_sanctioned_tool_that_is_not_the_entry(service):
    svc = service()
    svc.as_tool()
    assert answer(svc.talk(control_bytes("load")))["code"] == "peer-refused"
    assert svc.table.names() == []


def test_load_is_refused_from_a_peer_whose_environment_carries_an_agent_marker(service):
    svc = service()
    svc.win.processes[10] = facts(
        image=INTERP, command=f'"{INTERP}" "{ENTRY}" start', env=("CLAUDECODE",)
    )
    assert answer(svc.talk(control_bytes("load")))["code"] == "peer-refused"
    assert svc.table.names() == []


def test_a_child_with_its_markers_removed_reaches_the_prompt_and_gets_no_key(service):
    """A stripped marker gets a prompt and no key: no operation returns a key."""
    svc = service()
    assert load(svc)["ok"] is True
    svc.win.processes[10] = facts(image=r"C:\Users\u\child.exe")
    assert answer(svc.talk(b'{"v": 1, "service": "alpha"}\n')) == {
        "ok": False,
        "code": "proxy-only",
    }
    assert answer(svc.talk(request_bytes()))["code"] == "peer-refused"


def test_the_fourth_load_in_an_hour_is_rate_limited(service):
    svc = service()
    results = []
    for _ in range(4):
        results.append(load(svc))
        svc.as_entry()
        svc.talk(control_bytes("stop"))
    assert [r.get("state") or r.get("code") for r in results] == [
        "loaded",
        "loaded",
        "loaded",
        "rate-limited",
    ]


def test_stop_wipes_the_keys_and_leaves_the_service_idle(service):
    svc = service()
    load(svc)
    svc.as_entry()
    assert answer(svc.talk(control_bytes("stop"))) == {"ok": True, "state": "idle"}
    assert svc.table.names() == []
    svc.as_tool()
    assert answer(svc.talk(request_bytes()))["code"] == "not-loaded"


def test_stop_is_refused_from_a_peer_that_is_not_the_entry(service):
    svc = service()
    load(svc)
    assert answer(svc.talk(control_bytes("stop")))["code"] == "peer-refused"
    assert svc.table.names() == ["alpha", "beta"]


def test_a_failed_load_says_why_wipes_and_holds_nothing(service):
    svc = service(environ={})
    svc.as_entry()
    reply = answer(svc.talk(control_bytes("load")))
    assert reply["code"] == "not-loaded"
    assert "no signer pin is recorded" in reply["reason"] or "op" in reply["reason"]
    assert svc.table.names() == []


def test_a_stand_in_that_is_set_but_empty_fails_and_never_reads_the_backend(service):
    svc = service(environ={sw.STAND_IN_ENV: ""})
    svc.as_entry()
    reply = answer(svc.talk(control_bytes("load")))
    assert reply["code"] == "not-loaded"
    assert "plain ASCII token" in reply["reason"]


def test_the_cap_wipes_the_keys_and_the_service_stays_up_idle(service):
    svc = service(max_hours=1)
    load(svc)
    svc.clock.advance(3600 + 1)
    assert answer(svc.talk(request_bytes()))["code"] == "expired"
    assert svc.table.names() == []
    # Still serving: a new load, one approval later, works again.
    assert load(svc)["state"] == "loaded"


def test_status_reports_the_state_and_never_a_value(service):
    svc = service()
    svc.as_tool()
    idle = answer(svc.talk(control_bytes("status")))
    assert idle == {"ok": True, "state": "idle", "seconds_left": 0, "services": []}
    load(svc)
    held = answer(svc.talk(control_bytes("status")))
    assert held["state"] == "loaded" and held["services"] == ["alpha", "beta"]
    assert SENTINEL not in json.dumps(held)


# ------------------------------ the whole run, W16 ---------------------------


def test_no_frame_no_audit_line_and_no_status_file_holds_the_key(service, tmp_path):
    svc = service()
    load(svc)
    forms = [KEY.encode(), KEY.encode().hex().encode()]
    outputs = bytearray()
    for echo in (b"clean", forms[0], forms[1]):
        svc.upstream.response = FakeUpstreamResponse(200, [("X-Echo", "none")], [echo])
        outputs += bytes(svc.talk(request_bytes()).written)
    svc.talk(b'{"v": 1, "service": "alpha"}\n')
    svc.talk(request_bytes(method="TRACE"))
    svc.talk(request_bytes(service="gamma"))
    svc.as_tool()
    beat = tmp_path / "status"
    from keysteward.audit import beat_writer

    beat_writer(str(beat), time.time, svc.table.names, svc.server.cap_at)()
    everything = bytes(outputs) + "\n".join(svc.lines).encode() + beat.read_bytes()
    for form in forms:
        assert form not in everything


def test_a_flood_of_refusals_is_answered_but_logged_by_a_single_summary_line(service):
    svc = service()
    load(svc)
    before = len(svc.lines)
    for _ in range(45):
        svc.talk(b"{{{\n")
    new = svc.lines[before:]
    assert len([line for line in new if "result=malformed" in line]) == 30
    assert len([line for line in new if "audit suppressed" in line]) == 1


def test_one_tool_cannot_hold_more_than_four_of_the_eight_slots(service):
    svc = service()
    load(svc)
    handler = svc.server._handler
    for _ in range(4):
        assert handler._slots.acquire("example")
    assert answer(svc.talk(request_bytes()))["code"] == "limit"


def test_a_revert_that_fails_drops_the_client_and_the_service_goes_on(service):
    svc = service()
    load(svc)
    broken = FakePipeConnection(pid=10, incoming=request_bytes())

    def cannot() -> None:
        raise OSError("cannot revert")

    broken.revert = cannot  # type: ignore[method-assign]
    svc.win.listener.push(broken)
    deadline = time.monotonic() + 5
    while not broken.closed:
        assert time.monotonic() < deadline
        time.sleep(0.002)
    assert bytes(broken.written) == b""
    assert answer(svc.talk(request_bytes()))["ok"] is True


# ----------------------------- the service entry ------------------------------


def make_env(tmp_path, monkeypatch):
    """Windows paths on a host that has none: the same names, joined as this host does."""
    folder = tmp_path / "keysteward"
    monkeypatch.setattr(
        cfg, "config_path", lambda argument=None: str(folder / "config.toml")
    )
    monkeypatch.setattr(cfg, "state_dir", lambda: str(folder / "state"))
    monkeypatch.setattr(cfg, "status_path", lambda: str(folder / "state" / "status"))
    monkeypatch.setattr(cfg, "audit_path", lambda: str(folder / "state" / "audit.log"))


CONFIG_TEXT = f"""
services = ["alpha"]
user_sid = "{USER_SID}"
[sanctioned.tool]
path = 'C:\\Tools\\tool.exe'
services = ["alpha"]
[proxy.alpha]
host = "api.example.com"
header = "Authorization"
value_format = "Bearer {{key}}"
"""


def write_service_config(tmp_path) -> None:
    folder = tmp_path / "keysteward"
    folder.mkdir()
    (folder / "config.toml").write_text(CONFIG_TEXT)
    (folder / "state").mkdir()


def test_the_service_refuses_to_start_without_the_impersonation_privilege(
    tmp_path, monkeypatch
):
    make_env(tmp_path, monkeypatch)
    write_service_config(tmp_path)
    win = FakeWin32()
    win.privileges = frozenset()
    code = sw.run(
        win,
        lambda: True,
        environ={},
        search_path=[],
        executable="C:\\Python\\python.exe",
    )
    assert code == 2
    log = (tmp_path / "keysteward" / "state" / "audit.log").read_text()
    assert "SeImpersonatePrivilege" in log


def test_the_service_refuses_to_start_when_its_code_path_is_user_writable(
    tmp_path, monkeypatch
):
    make_env(tmp_path, monkeypatch)
    write_service_config(tmp_path)
    win = FakeWin32()
    from winfakes import USERS_SID

    win.writers["C:\\Python\\Lib"] = frozenset({USERS_SID})
    code = sw.run(
        win,
        lambda: True,
        environ={},
        search_path=["C:\\Python\\Lib"],
        executable="C:\\Python\\python.exe",
        exists=lambda path: True,
    )
    assert code == 2
    log = (tmp_path / "keysteward" / "state" / "audit.log").read_text()
    assert "a search-path entry" in log and "can be changed by" in log


def test_the_service_refuses_to_start_when_the_environment_carries_a_service_name(
    tmp_path, monkeypatch
):
    make_env(tmp_path, monkeypatch)
    write_service_config(tmp_path)
    code = sw.run(
        FakeWin32(),
        lambda: True,
        environ={"alpha": "x"},
        search_path=[],
        executable="C:\\Python\\python.exe",
    )
    assert code == 2


def test_the_service_hardens_binds_serves_and_stops_cleanly(tmp_path, monkeypatch):
    make_env(tmp_path, monkeypatch)
    write_service_config(tmp_path)
    win = FakeWin32()
    stops = iter([False, False, True])
    code = sw.run(
        win,
        lambda: next(stops),
        environ={},
        search_path=[],
        executable="C:\\Python\\python.exe",
        sleep=lambda seconds: None,
    )
    assert code == 0
    assert win.hardened and win.hardened[0][0].startswith("S-1-5-80-")
    assert win.created_pipes == [(r"\\.\pipe\keysteward", USER_SID)]
    assert win.listener.closed
    log = (tmp_path / "keysteward" / "state" / "audit.log").read_text()
    assert "serving nobody" in log  # Windows is not yet in the measured set


def test_a_failed_hardening_stops_the_service_before_any_pipe(tmp_path, monkeypatch):
    make_env(tmp_path, monkeypatch)
    write_service_config(tmp_path)
    win = FakeWin32()
    win.harden_error = OSError(5, "denied")
    code = sw.run(
        win,
        lambda: True,
        environ={},
        search_path=[],
        executable="C:\\Python\\python.exe",
    )
    assert code == 2
    assert win.created_pipes == []


def test_connections_past_the_concurrency_bound_are_dropped_unread(service):
    svc = service()
    held = []
    for _ in range(20):
        conn = FakePipeConnection(incoming=b"")
        conn.read_delay = lambda reads: time.sleep(0.6)
        held.append(conn)
        svc.win.listener.push(conn)
    time.sleep(0.3)
    dropped = [c for c in held if c.closed and c.reads == 0]
    assert len(dropped) == 20 - 16
    deadline = time.monotonic() + 10
    while not all(c.closed for c in held):
        assert time.monotonic() < deadline
        time.sleep(0.01)


def test_a_stop_that_arrives_while_a_load_waits_for_its_approval_wins(service):
    svc = service()
    release = threading.Event()
    entered = threading.Event()

    def slow_loader() -> None:
        entered.set()
        release.wait(5)
        svc.table.load("alpha", b"late-value")

    svc.server._loader = slow_loader
    svc.as_entry()
    loading = FakePipeConnection(pid=10, incoming=control_bytes("load"))
    svc.win.listener.push(loading)
    assert entered.wait(5)
    assert answer(svc.talk(control_bytes("stop"))) == {"ok": True, "state": "idle"}
    release.set()
    deadline = time.monotonic() + 5
    while not loading.closed:
        assert time.monotonic() < deadline
        time.sleep(0.002)
    assert answer(loading)["code"] == "not-loaded"
    assert svc.table.names() == []
    assert svc.server.state() == "idle"


def test_a_stop_wipes_the_table_while_it_holds_the_state_lock(service):
    """A load starting after the epoch moves must not be wiped but still reported loaded."""
    svc = service()
    load(svc)
    held = []
    original = svc.table.wipe

    def watching() -> None:
        held.append(svc.server._lock.locked())
        original()

    svc.table.wipe = watching  # type: ignore[method-assign]
    svc.as_entry()
    svc.talk(control_bytes("stop"))
    assert held and held[0] is True


def test_a_flood_of_get_requests_is_answered_but_logged_by_a_single_summary_line(
    service,
):
    svc = service()
    before = len(svc.lines)
    for _ in range(45):
        svc.talk(b'{"v": 1, "service": "alpha"}\n')
    new = svc.lines[before:]
    assert len([line for line in new if "result=proxy-only" in line]) == 30
    assert len([line for line in new if "audit suppressed" in line]) == 1


class AdvanceOnConnect(FakeUpstream):
    """A connector that pushes the clock past the service cap while connecting."""

    svc = None

    def __call__(self, proxy, address, limits):  # type: ignore[no-untyped-def]
        self.svc.clock.advance(3600 + 1)
        return super().__call__(proxy, address, limits)


def test_the_cap_passing_during_the_upstream_connect_sends_no_key(service):
    upstream = AdvanceOnConnect(FakeUpstreamResponse(200, [], [b"hello"]))
    svc = service(max_hours=1, upstream=upstream)
    upstream.svc = svc
    load(svc)
    conn = svc.talk(request_bytes())
    assert upstream.sent == [], "the key went upstream after the cap"
    assert answer(conn)["code"] == "expired", (
        f"the answer was not expired: {answer(conn)!r}"
    )


OLD_STAND_IN_ENV = "KEY_BROKER_STAND_IN_VALUE"


def test_the_old_selector_name_alone_serves_stand_in_values(service):
    svc = service(environ={OLD_STAND_IN_ENV: SENTINEL})
    reply = load(svc)
    assert reply.get("code") != "not-loaded", reply
    assert svc.table.names() != []


def test_the_new_selector_wins_over_the_old_one(service):
    svc = service(environ={sw.STAND_IN_ENV: SENTINEL, OLD_STAND_IN_ENV: ""})
    reply = load(svc)
    assert reply.get("code") != "not-loaded", reply
    assert svc.table.names() != []


def test_an_empty_new_selector_with_the_old_one_set_never_reads_the_backend(service):
    svc = service(environ={sw.STAND_IN_ENV: "", OLD_STAND_IN_ENV: SENTINEL})
    svc.as_entry()
    reply = answer(svc.talk(control_bytes("load")))
    assert reply["code"] == "not-loaded"
    assert "plain ASCII token" in reply["reason"]
    assert svc.table.names() == []


def test_an_empty_old_selector_alone_never_reads_the_backend(service):
    svc = service(environ={OLD_STAND_IN_ENV: ""})
    svc.as_entry()
    reply = answer(svc.talk(control_bytes("load")))
    assert reply["code"] == "not-loaded"
    assert "plain ASCII token" in reply["reason"]
