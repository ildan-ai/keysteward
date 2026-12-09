"""The v2 proxy request on the Unix socket: the decision order and the refusals."""

import itertools
import json
import socket
import sys

import pytest

from keysteward import proxy as px
from keysteward import server as kserver
from keysteward.peer.base import PeerVerdict
from test_broker import SENTINEL, loaded_table  # noqa: F401
from test_win_proxy import decode, proxy_config
from winfakes import FakeUpstream, FakeUpstreamResponse

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix socket")
SERVICES = ("alpha", "beta", "gamma")
SOCKET_FOLDER = itertools.count()


def v2_line(body=b"", **changes):
    line = {
        "v": 2,
        "op": "request",
        "service": "alpha",
        "method": "POST",
        "path": "/v1/things",
        "headers": {"Content-Type": "application/json"},
        "body_len": len(body),
    }
    line.update(changes)
    return json.dumps(line).encode() + b"\n"


class ToolVerifier:
    def __init__(self, tool="tool", allow=True, why=None):
        self.tool, self.allow, self.why = tool, allow, why

    def verify(self, conn):
        return PeerVerdict(self.tool if self.allow else None, 4242, self.why)


class Setup:
    """Builds and owns the server; `make` stops every server it built."""

    def __init__(
        self, directory, verifier=None, upstream=None, proxy=True, config=None
    ):
        self.lines = []
        self.upstream = upstream or FakeUpstream(
            FakeUpstreamResponse(200, [("Content-Type", "text/plain")], [b"hello"])
        )
        self.table = loaded_table(SERVICES)
        config = config or proxy_config(services=SERVICES)
        handler = lambda log: px.ProxyHandler(  # noqa: E731
            config,
            self.table,
            connector=self.upstream,
            log=log,
            stamp=lambda: "T",
            resolver=lambda host, port: ["93.184.216.34"],
        )
        self.path = str(directory / f"s{next(SOCKET_FOLDER)}" / "b.sock")
        self.server = kserver.Server(
            self.table,
            verifier or ToolVerifier(),
            self.path,
            services=SERVICES,
            scopes={"tool": SERVICES, "narrow": ("gamma",)},
            get_services=("gamma",),
            log=self.lines.append,
            elapsed=lambda: 0.0,
            max_seconds=3600.0,
            proxy_factory=handler if proxy else None,
        )
        self.server.acquire()
        self.server.bind()


@pytest.fixture
def make(short_dir):
    made = []

    def build(verifier=None, upstream=None, proxy=True, config=None):
        setup = Setup(short_dir, verifier, upstream, proxy, config)
        made.append(setup)
        return setup

    yield build
    for setup in made:
        setup.server.stop()


def roundtrip(setup, payload):
    """One connection: send everything, then read every byte until the close."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(30)
        sock.connect(setup.path)
        try:
            sock.sendall(payload)
        except OSError:
            pass
        try:
            return sock.makefile("rb").read()
        except OSError:
            return b""


def ask_v2(setup, body=b"", **changes):
    return roundtrip(setup, v2_line(body, **changes) + body)


ask_raw = roundtrip


def test_a_v2_request_is_relayed_with_the_key_added_by_the_server(make):
    setup = make()
    raw = ask_v2(setup, body=b"{}")
    head, body, trailer = decode(raw)
    assert head == {
        "ok": True,
        "status": 200,
        "headers": {"Content-Type": "text/plain"},
        "stream": True,
    }
    assert (body, trailer) == (b"hello", {"result": "ok"})
    method, path, headers, sent = setup.upstream.sent[0]
    assert (method, path, sent) == ("POST", "/v1/things", b"{}")
    assert dict(headers)["Authorization"] == "Bearer " + SENTINEL + "-alpha"
    assert any("service=alpha" in line and "result=ok" in line for line in setup.lines)
    assert (SENTINEL + "-alpha").encode() not in raw
    assert all((SENTINEL + "-alpha") not in line for line in setup.lines)


def test_a_refused_peer_is_peer_refused_with_its_reason_and_no_connection(make):
    setup = make(verifier=ToolVerifier(allow=False, why="not-listed"))
    raw = ask_v2(setup, body=b"x" * (2 * 1024 * 1024))
    assert raw == b'{"ok": false, "code": "peer-refused"}\n'
    assert setup.upstream.connects == []
    assert any(
        "result=peer-refused" in line and "why=not-listed" in line
        for line in setup.lines
    )


def test_a_tool_outside_its_scope_is_peer_refused_with_why_scope(make):
    setup = make(verifier=ToolVerifier("narrow"))
    head, _, _ = decode(ask_v2(setup, service="alpha"))
    assert head == {"ok": False, "code": "peer-refused"}
    assert setup.upstream.connects == []
    assert any(
        "result=peer-refused" in line and "why=scope" in line for line in setup.lines
    )


def test_a_request_for_a_get_service_is_refused_with_its_reason(make):
    setup = make()
    head, _, _ = decode(ask_v2(setup, service="gamma"))
    assert head == {
        "ok": False,
        "code": "unknown-service",
        "reason": "gamma is a get service; ask with get",
    }
    assert setup.upstream.connects == []


def test_an_unknown_service_is_unknown_for_a_listed_peer_and_peer_refused_for_an_unlisted_one(
    make,
):
    setup = make()
    head, _, _ = decode(ask_v2(setup, service="zeta"))
    assert head == {"ok": False, "code": "unknown-service"}
    refused = make(verifier=ToolVerifier(allow=False, why="not-listed"))
    head, _, _ = decode(ask_v2(refused, service="zeta"))
    assert head == {"ok": False, "code": "peer-refused"}
    assert refused.upstream.connects == []


def test_a_get_for_a_proxy_service_is_proxy_only_and_a_get_service_still_returns_its_value(
    make,
):
    setup = make()
    assert ask_raw(setup, b'{"v": 1, "service": "alpha"}\n') == (
        b'{"ok": false, "code": "proxy-only"}\n'
    )
    got = json.loads(ask_raw(setup, b'{"v": 1, "service": "gamma"}\n'))
    assert got == {"ok": True, "value": SENTINEL + "-gamma"}


def test_without_a_proxy_factory_a_v2_line_is_malformed(make):
    setup = make(proxy=False)
    head, _, _ = decode(ask_v2(setup))
    assert head == {"ok": False, "code": "malformed"}
    got = json.loads(ask_raw(setup, b'{"v": 1, "service": "gamma"}\n'))
    assert got == {"ok": True, "value": SENTINEL + "-gamma"}
