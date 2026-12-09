"""The scope check on Windows: a sanctioned tool may ask only for its own services."""

import inspect

import pytest

from keysteward import service_windows as sw
from keysteward.server_windows import WindowsServer
from test_win_peer import ENTRY, TOOL, facts
from test_win_proxy import proxy_config
from test_win_server import (
    STAND_IN,
    Service,
    answer,
    control_bytes,
    load,
    request_bytes,
    service,  # noqa: F401
    windows_platform,  # noqa: F401
)
from winfakes import FakeClock, FakeUpstream, FakeUpstreamResponse, FakeWin32

OTHER = r"C:\Tools\other.exe"
SCOPES = {"example": ("alpha",), "other": ("beta",)}


def _build(scopes):
    """The `Service` setup with two sanctioned tools, each with its own scope."""
    svc = Service.__new__(Service)
    svc.win = FakeWin32()
    svc.win.processes[10] = facts()
    svc.lines = []
    svc.clock = FakeClock()
    config = proxy_config(
        sanctioned={"example": TOOL, "other": OTHER},
        scopes=scopes,
        max_seconds=14 * 3600.0,
    )
    svc.upstream = FakeUpstream(
        FakeUpstreamResponse(200, [("Content-Type", "text/plain")], [b"hello"])
    )
    svc.server, svc.table = sw.build(
        svc.win,
        config,
        environ=STAND_IN,
        audit=svc.lines.append,
        measured=frozenset({"win32"}),
        entries=(ENTRY,),
        elapsed=svc.clock,
        connector=svc.upstream,
        resolver=lambda host, port: ["93.184.216.34"],
    )
    return svc.start()


@pytest.fixture
def two():
    made = []

    def make(**kwargs):
        item = _build(kwargs.pop("scopes", SCOPES))
        made.append(item)
        return item

    yield make
    for item in made:
        item.stop()


def ask(svc, service_name, image=TOOL):
    svc.win.processes[10] = facts(image=image)
    return answer(svc.talk(request_bytes(service=service_name)))


# -------------------------------- the scope ---------------------------------


def test_a_tool_asking_outside_its_scope_is_peer_refused_and_nothing_is_read_or_connected(
    two,
):
    svc = two()
    assert load(svc)["ok"] is True
    calls = []
    original = svc.table.get

    def counting(name):
        calls.append(name)
        return original(name)

    svc.table.get = counting  # type: ignore[method-assign]
    assert ask(svc, "beta") == {"ok": False, "code": "peer-refused"}
    assert svc.upstream.connects == []
    assert calls == []
    assert any(
        "result=peer-refused" in line and "why=scope" in line for line in svc.lines
    )


def test_a_tool_asking_inside_its_scope_is_served(two):
    svc = two()
    assert load(svc)["ok"] is True
    assert ask(svc, "alpha")["ok"] is True
    assert ask(svc, "beta", image=OTHER)["ok"] is True


def test_the_check_uses_the_peer_that_asked_not_the_first_tool(two):
    svc = two()
    assert load(svc)["ok"] is True
    assert ask(svc, "alpha", image=OTHER) == {"ok": False, "code": "peer-refused"}


def test_a_flood_of_scope_refusals_is_suppressed_like_other_refusals(two):
    svc = two()
    load(svc)
    before = len(svc.lines)
    for _ in range(40):
        ask(svc, "beta")
    new = svc.lines[before:]
    logged = [line for line in new if "result=peer-refused" in line]
    assert 0 < len(logged) < 40
    assert any("audit suppressed" in line for line in new)


def test_an_empty_scope_map_refuses_every_request_fail_closed(two):
    svc = two(scopes={})
    assert load(svc)["ok"] is True
    assert ask(svc, "alpha") == {"ok": False, "code": "peer-refused"}


def test_scopes_are_a_required_keyword_of_the_server():
    parameter = inspect.signature(WindowsServer).parameters["scopes"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty


def test_get_and_control_verbs_are_not_scoped(two):
    svc = two()
    load(svc)
    svc.win.processes[10] = facts()
    assert answer(svc.talk(b'{"v": 1, "service": "alpha"}\n')) == {
        "ok": False,
        "code": "proxy-only",
    }
    assert answer(svc.talk(control_bytes("status")))["ok"] is True
    svc.as_entry()
    assert answer(svc.talk(control_bytes("stop")))["ok"] is True
