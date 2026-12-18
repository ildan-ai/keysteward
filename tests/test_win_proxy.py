"""The Windows proxy: framing bounds, the allow-list, relay, limits and the reflection scan."""

import base64
import binascii
import json
import ssl
import struct
import urllib.parse
from typing import Dict, List, Optional, Tuple

import pytest

from keysteward import config as cfg
from keysteward import proxy as px
from keysteward.table import KeyTable
from winfakes import (
    SENTINEL,
    USER_SID,
    FakeClock,
    FakeUpstream,
    FakeUpstreamResponse,
    RecordingSink,
    ScriptedSource,
)

KEY = SENTINEL + "-alpha"
LIMITS = cfg.DEFAULT_LIMITS


# ------------------------------ the header line -----------------------------


def read_line(data: bytes, **kwargs) -> bytes:
    return px.Stream(ScriptedSource(data, **kwargs)).read_line(
        px.MAX_HEADER_LINE, px.HEADER_SECONDS
    )


def test_a_line_within_the_cap_is_read_without_its_line_feed():
    assert read_line(b'{"v":1}\nBODY') == b'{"v":1}'


def test_the_bytes_after_the_line_stay_for_the_body():
    stream = px.Stream(ScriptedSource(b'{"v":1}\nBODYBODY'))
    stream.read_line(px.MAX_HEADER_LINE, px.HEADER_SECONDS)
    assert stream.read_exact(8, 5) == b"BODYBODY"


def test_a_line_over_the_cap_is_refused_and_never_buffered_past_it():
    source = ScriptedSource(b"x" * (px.MAX_HEADER_LINE * 4) + b"\n")
    with pytest.raises(px.Malformed, match="too long or has no line feed"):
        px.Stream(source).read_line(px.MAX_HEADER_LINE, px.HEADER_SECONDS)
    assert source.bytes_asked <= px.MAX_HEADER_LINE


def test_a_line_with_no_line_feed_in_the_space_is_refused():
    with pytest.raises(px.Malformed, match="no line feed"):
        read_line(b"y" * px.MAX_HEADER_LINE)


def test_a_line_exactly_at_the_cap_with_its_line_feed_is_read():
    body = b"z" * (px.MAX_HEADER_LINE - 1)
    assert read_line(body + b"\n") == body


def test_a_slow_sender_is_cut_off_at_the_header_deadline():
    clock = FakeClock()
    source = ScriptedSource(b"x" * 100, drip=True, clock=clock, seconds_per_read=1.0)
    with pytest.raises(px.Malformed, match="too slowly"):
        px.Stream(source, clock).read_line(px.MAX_HEADER_LINE, px.HEADER_SECONDS)


def test_a_sender_that_goes_silent_is_cut_off():
    with pytest.raises(px.Malformed, match="too slowly"):
        read_line(b"abc", stall=True)


def test_an_end_of_input_before_the_line_feed_is_refused():
    with pytest.raises(px.Malformed, match="ended before"):
        read_line(b"abc")


def request(**changes) -> bytes:
    body = {
        "v": 1,
        "op": "request",
        "service": "alpha",
        "method": "POST",
        "path": "/v1/things",
        "headers": {"Content-Type": "application/json"},
        "body_len": 2,
    }
    body.update(changes)
    return json.dumps(body).encode()


def test_a_well_formed_request_parses():
    header = px.parse_request_header(request(), LIMITS)
    assert header == px.RequestHeader(
        "request",
        service="alpha",
        method="POST",
        path="/v1/things",
        headers=(("Content-Type", "application/json"),),
        body_len=2,
    )


def test_the_old_get_shape_parses_as_get():
    header = px.parse_request_header(b'{"v": 1, "service": "alpha"}', LIMITS)
    assert header.op == "get"
    assert header.service == "alpha"


@pytest.mark.parametrize("verb", ["load", "stop", "status"])
def test_a_control_verb_parses(verb):
    assert (
        px.parse_request_header(json.dumps({"v": 1, "op": verb}).encode(), LIMITS).op
        == verb
    )


HOSTILE_LINES = [
    ("not json", b"{nope", "not JSON"),
    ("not an object", b"[1]", "not an object"),
    (
        "nested a thousand deep",
        b'{"v": 1, "a": ' + b"[" * 1000 + b"]" * 1000 + b"}",
        "nested too deeply",
    ),
    (
        "a list nested a thousand deep",
        b"[" * 1000 + b"]" * 1000,
        "(nested too deeply|not an object)",
    ),
    (
        "nested in the header map",
        request(headers={"a": {"b": {"c": 1}}}),
        "nested too deeply",
    ),
    (
        "33 headers",
        request(headers={f"h{i}": "v" for i in range(33)}),
        "too many headers",
    ),
    ("a long name", request(headers={"n" * 65: "v"}), "name is too long"),
    ("a long value", request(headers={"n": "v" * 8193}), "value is too long"),
    ("a number value", request(headers={"n": 1}), "not text"),
    (
        "body_len over",
        request(body_len=LIMITS.request_bytes + 1),
        "over the request limit",
    ),
    ("body_len negative", request(body_len=-1), "not a length"),
    ("body_len bool", request(body_len=True), "not a length"),
    ("body_len text", request(body_len="2"), "not a length"),
    ("wrong version", request(v=2), "no version 1"),
    ("version bool", request(v=True), "no version 1"),
    ("extra field", request(extra=1), "wrong fields"),
    ("missing field", json.dumps({"v": 1, "op": "request"}).encode(), "wrong fields"),
    ("unknown op", json.dumps({"v": 1, "op": "dump"}).encode(), "wrong fields"),
    ("service not text", request(service=5), "service is not text"),
    ("method not text", request(method=5), "method is not text"),
    ("path not text", request(path=5), "path is not text"),
    ("headers a list", request(headers=[]), "not a map"),
]


@pytest.mark.parametrize(
    "line, reason", [h[1:] for h in HOSTILE_LINES], ids=[h[0] for h in HOSTILE_LINES]
)
def test_a_hostile_request_line_is_malformed_with_its_reason(line, reason):
    with pytest.raises(px.Malformed, match=reason):
        px.parse_request_header(line, LIMITS)


def test_32_headers_are_accepted_at_the_bound():
    line = request(headers={f"h{i}": "v" for i in range(32)})
    assert len(px.parse_request_header(line, LIMITS).headers) == 32


def test_a_body_len_at_the_request_limit_is_accepted():
    assert px.parse_request_header(
        request(body_len=LIMITS.request_bytes), LIMITS
    ).body_len


def test_a_lowered_request_limit_applies():
    small = cfg.ProxyLimits(request_bytes=10)
    with pytest.raises(px.Malformed, match="over the request limit"):
        px.parse_request_header(request(body_len=11), small)


# ------------------------------- the allow-list -----------------------------


def proxy_config(**changes) -> cfg.Config:
    proxies = {
        "alpha": cfg.ProxyService(
            host="api.example.com",
            port=443,
            header="Authorization",
            value_format="Bearer {key}",
            pass_headers=("anthropic-version",),
        ),
        "beta": cfg.ProxyService(
            host="api2.example.org",
            port=8443,
            header="x-api-key",
            value_format="{key}",
            pass_headers=(),
        ),
    }
    values = dict(
        services=("alpha", "beta"),
        sanctioned={},
        vault="V",
        account=None,
        op="",
        max_seconds=3600.0,
        socket_override=None,
        user_sid=USER_SID,
        proxies=proxies,
    )
    values.update(changes)
    return cfg.Config(**values)  # type: ignore[arg-type]


def header(**changes) -> px.RequestHeader:
    return px.parse_request_header(request(**changes), LIMITS)


def refusal_of(config, h) -> px.Refusal:
    with pytest.raises(px.Refusal) as caught:
        px.check_request(h, config)
    return caught.value


def test_a_clean_request_names_the_configured_upstream():
    assert px.check_request(header(), proxy_config()).host == "api.example.com"


def test_an_unlisted_service_is_unknown_service():
    assert refusal_of(proxy_config(), header(service="gamma")).code == "unknown-service"


@pytest.mark.parametrize(
    "method", ["HEAD", "OPTIONS", "get", "TRACE", "CONNECT", "", "GET "]
)
def test_a_method_not_listed_is_malformed_with_its_reason(method):
    refusal = refusal_of(proxy_config(), header(method=method))
    assert (refusal.code, refusal.reason) == ("malformed", "the method is not allowed")


@pytest.mark.parametrize("method", px.METHODS)
def test_each_listed_method_is_allowed(method):
    assert px.check_request(header(method=method), proxy_config())


@pytest.mark.parametrize(
    "path",
    [
        "v1/things",
        "",
        "/a b",
        "/a\r\nHost: evil",
        "/a\nb",
        "/a#frag",
        "/café",
        "/" + "a" * px.MAX_PATH,
        "//evil.example.com@x/",
        "/\x00",
        "/a\tb",
    ],
    ids=lambda p: repr(p)[:24],
)
def test_a_path_outside_the_rule_is_malformed_with_its_reason(path):
    if path == "//evil.example.com@x/":
        # An absolute-looking path is still a path: the host is the configured one.
        assert (
            px.check_request(header(path=path), proxy_config()).host
            == "api.example.com"
        )
        return
    refusal = refusal_of(proxy_config(), header(path=path))
    assert (refusal.code, refusal.reason) == ("malformed", "the path is not allowed")


def test_a_path_of_the_longest_allowed_length_is_accepted():
    assert px.check_request(header(path="/" + "a" * (px.MAX_PATH - 1)), proxy_config())


@pytest.mark.parametrize("name", ["Authorization", "AUTHORIZATION", "authorization"])
def test_the_credential_header_from_a_client_is_refused_not_replaced(name):
    refusal = refusal_of(proxy_config(), header(headers={name: "Bearer stolen"}))
    assert refusal.reason == "a client may not send the credential header"


@pytest.mark.parametrize(
    "name", ["Host", "Cookie", "X-Anything", "Content-Length", "Transfer-Encoding"]
)
def test_a_header_not_on_the_list_is_refused(name):
    refusal = refusal_of(proxy_config(), header(headers={name: "v"}))
    assert (refusal.code, refusal.reason) == ("malformed", "a header is not allowed")


@pytest.mark.parametrize("value", ["a\rb", "a\nb", "a\0b", "café"])
def test_a_header_value_with_a_break_nul_or_non_ascii_is_refused(value):
    refusal = refusal_of(proxy_config(), header(headers={"Accept": value}))
    assert refusal.reason == "a header value is not allowed"


def test_the_built_in_and_configured_pass_headers_are_allowed():
    h = header(
        headers={
            "content-type": "x/y",
            "ACCEPT": "*/*",
            "Anthropic-Version": "2023-06-01",
        }
    )
    assert px.check_request(h, proxy_config())


def test_a_pass_header_of_another_service_is_not_allowed_here():
    refusal = refusal_of(
        proxy_config(), header(service="beta", headers={"anthropic-version": "1"})
    )
    assert refusal.reason == "a header is not allowed"


# ----------------------- what the service sends upstream --------------------


def test_the_upstream_request_is_built_by_the_service():
    proxy = proxy_config().proxies["alpha"]
    h = header(headers={"Content-Type": "application/json", "anthropic-version": "1"})
    built = dict(px.build_request_headers(proxy, h, "THE-KEY"))
    assert built["Host"] == "api.example.com"
    assert built["Authorization"] == "Bearer THE-KEY"
    assert built["Accept-Encoding"] == "identity"
    assert built["Connection"] == "close"
    assert built["Content-Length"] == "2"
    assert built["Content-Type"] == "application/json"


def test_a_non_default_port_is_in_the_host_header():
    proxy = proxy_config().proxies["beta"]
    built = dict(px.build_request_headers(proxy, header(service="beta"), "K"))
    assert built["Host"] == "api2.example.org:8443"
    assert built["x-api-key"] == "K"


# ----------------------------- the reflection scan --------------------------


def surround(forms_of: bytes, prefix: int, suffix: int) -> bytes:
    return b"p" * prefix + forms_of + b"s" * suffix


def encodings_of(key: bytes, prefix: int, suffix: int) -> Dict[str, bytes]:
    """The key as an upstream might echo it inside other bytes, at any alignment."""
    around = b"\x01" * prefix + key + b"\x02" * suffix
    text = key.decode()
    return {
        "exact": b"p" * prefix + key + b"s" * suffix,
        "b64": base64.b64encode(around),
        "b64url": base64.urlsafe_b64encode(around),
        "b64-nopad": base64.b64encode(around).rstrip(b"="),
        "hex-lower": binascii.hexlify(key),
        "hex-upper": binascii.hexlify(key).upper(),
        "percent": urllib.parse.quote(text, safe="").encode(),
        "percent-all-upper": b"".join(b"%%%02X" % b for b in key),
        "percent-all-lower": b"".join(b"%%%02x" % b for b in key),
        "json": json.dumps(text)[1:-1].encode(),
    }


ODD_KEY = b"k/e+y=with-odd_chars/and+more=="


@pytest.mark.parametrize("key", [KEY.encode(), ODD_KEY], ids=["plain", "odd"])
@pytest.mark.parametrize("prefix", range(6))
@pytest.mark.parametrize("suffix", range(4))
def test_every_encoded_form_in_every_alignment_is_caught(key, prefix, suffix):
    scanner = px.ReflectionScanner(key)
    for name, body in encodings_of(key, prefix, suffix).items():
        if name in ("exact",):
            body = b"p" * prefix + key + b"s" * suffix
        with pytest.raises(px.Reflected):
            px.ReflectionScanner(key).check(b"<<" + body + b">>")
    assert scanner  # built once per key


def split_feed(key: bytes, data: bytes, at: int) -> Tuple[bytes, Optional[str]]:
    scanner = px.ReflectionScanner(key)
    sent = b""
    try:
        sent += scanner.scan(data[:at])
        sent += scanner.scan(data[at:])
        sent += scanner.finish()
    except px.Reflected:
        return sent, "reflected"
    return sent, None


@pytest.mark.parametrize("key", [KEY.encode(), ODD_KEY], ids=["plain", "odd"])
def test_a_form_split_across_a_chunk_boundary_at_every_offset_is_caught_unsent(key):
    for name, body in encodings_of(key, 0, 0).items():
        message = b"lead-in " + body + b" trailer"
        for at in range(1, len(message)):
            sent, verdict = split_feed(key, message, at)
            assert verdict == "reflected", (name, at)
            # No byte of the form left before the whole form was seen.
            assert body[: min(len(body), 4)] not in sent or name == "percent", (
                name,
                at,
            )
            assert body not in sent


def test_a_clean_stream_passes_through_whole_and_in_order():
    scanner = px.ReflectionScanner(KEY.encode())
    out = scanner.scan(b"data: hello\n\n") + scanner.scan(b"data: bye\n\n")
    out += scanner.finish()
    assert out == b"data: hello\n\ndata: bye\n\n"


def test_a_chunk_is_not_held_back_when_it_cannot_start_a_form():
    scanner = px.ReflectionScanner(KEY.encode())
    assert scanner.scan(b"{}\n\n") == b"{}\n\n"


def test_only_a_possible_start_of_a_form_is_held_back():
    scanner = px.ReflectionScanner(KEY.encode())
    sent = scanner.scan(b"hello " + KEY.encode()[:5])
    assert sent == b"hello "
    assert scanner.finish() == KEY.encode()[:5]


def test_the_window_is_the_longest_form_minus_one():
    scanner = px.ReflectionScanner(KEY.encode())
    longest = max(len(f) for f in px.encoded_forms(KEY.encode()))
    # More than a form's length of look-alike bytes is never all held back.
    first = KEY.encode()[:1]
    sent = scanner.scan(first * (longest * 2))
    assert len(sent) >= longest


def test_a_different_value_is_not_a_reflection():
    scanner = px.ReflectionScanner(KEY.encode())
    scanner.check(b"some other value " + base64.b64encode(b"not the key at all"))


def test_forms_are_unique_and_none_is_empty():
    forms = px.encoded_forms(KEY.encode())
    assert len(forms) == len(set(forms))
    assert all(forms)


# --------------------------------- the handler ------------------------------


class Rig:
    def __init__(self, upstream=None, config=None, resolver=None, clock=None) -> None:
        self.upstream = upstream or FakeUpstream(
            FakeUpstreamResponse(200, [("Content-Type", "text/plain")], [b"hello"])
        )
        self.table = KeyTable()
        self.table.load("alpha", KEY.encode())
        self.table.load("beta", (KEY + "-b").encode())
        self.lines: List[str] = []
        self.clock = clock or FakeClock()
        self.handler = px.ProxyHandler(
            config or proxy_config(),
            self.table,
            connector=self.upstream,
            resolver=resolver or (lambda host, port: ["93.184.216.34"]),
            clock=self.clock,
            log=self.lines.append,
            stamp=lambda: "T",
        )

    def send(self, h=None, body: bytes = b"{}", tool="tool", pid=77, sink=None):
        sink = sink or RecordingSink()
        stream = px.Stream(ScriptedSource(body), self.clock)
        outcome = self.handler.handle(h or header(), stream, sink, tool=tool, pid=pid)
        return outcome, sink


def decode(data: bytes) -> Tuple[dict, bytes, Optional[dict]]:
    """(answer header, body, trailer). An answer that is only a code has no body."""
    line, _, rest = data.partition(b"\n")
    head = json.loads(line)
    if not head.get("ok"):
        return head, b"", None
    body = b""
    while True:
        (size,) = struct.unpack(">I", rest[:4])
        rest = rest[4:]
        if size == 0:
            break
        body += rest[:size]
        rest = rest[size:]
    trailer = json.loads(rest.split(b"\n", 1)[0])
    return head, body, trailer


def test_a_request_is_relayed_with_the_credential_added_by_the_service():
    rig = Rig()
    outcome, sink = rig.send()
    head, body, trailer = decode(sink.data)
    assert head == {
        "ok": True,
        "status": 200,
        "headers": {"Content-Type": "text/plain"},
        "stream": True,
    }
    assert (body, trailer) == (b"hello", {"result": "ok"})
    method, path, headers, sent_body = rig.upstream.sent[0]
    assert (method, path, sent_body) == ("POST", "/v1/things", b"{}")
    assert dict(headers)["Authorization"] == f"Bearer {KEY}"
    assert outcome.result == "ok" and outcome.status == 200
    assert (outcome.request_bytes, outcome.response_bytes) == (2, 5)


def test_the_service_connects_to_the_address_it_checked():
    rig = Rig(resolver=lambda host, port: ["93.184.216.34", "93.184.216.35"])
    rig.send()
    assert rig.upstream.connects == [("api.example.com", "93.184.216.34")]


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.9",
        "192.168.1.1",
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "100.64.0.1",
        "::1",
        "fe80::1",
        "fd00::1",
        "::",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "ff02::1",
    ],
)
def test_a_name_that_resolves_inside_the_machine_is_upstream_unreachable(address):
    rig = Rig(resolver=lambda host, port: ["93.184.216.34", address])
    outcome, sink = rig.send()
    assert decode(sink.data)[0] == {"ok": False, "code": "upstream-unreachable"}
    assert rig.upstream.connects == []
    assert outcome.result == "upstream-unreachable"


def test_a_name_that_does_not_resolve_is_upstream_unreachable():
    def fail(host, port):
        raise OSError("no such host")

    rig = Rig(resolver=fail)
    assert decode(rig.send()[1].data)[0]["code"] == "upstream-unreachable"
    assert rig.upstream.connects == []


def test_a_request_naming_another_host_still_goes_to_the_configured_one():
    rig = Rig()
    rig.send(header(path="/redirect?to=http://evil.example.net/&host=evil"))
    assert rig.upstream.connects[0][0] == "api.example.com"
    assert dict(rig.upstream.sent[0][2])["Host"] == "api.example.com"


@pytest.mark.parametrize(
    "changes",
    [
        {"method": "TRACE"},
        {"path": "/a b"},
        {"path": "/a\r\nX: y"},
        {"headers": {"Authorization": "x"}},
        {"headers": {"X-Other": "x"}},
        {"headers": {"Accept": "a\nb"}},
        {"path": "/" + "a" * px.MAX_PATH},
    ],
)
def test_a_refused_request_makes_no_upstream_connection(changes):
    rig = Rig()
    outcome, sink = rig.send(header(**changes))
    assert decode(sink.data)[0] == {"ok": False, "code": "malformed"}
    assert rig.upstream.connects == [] and rig.upstream.sent == []


def test_an_unknown_service_makes_no_upstream_connection():
    rig = Rig()
    outcome, sink = rig.send(header(service="gamma"))
    assert decode(sink.data)[0]["code"] == "unknown-service"
    assert rig.upstream.connects == []


def test_a_service_that_is_not_loaded_is_not_loaded():
    rig = Rig()
    rig.table.wipe()
    outcome, sink = rig.send()
    assert decode(sink.data)[0]["code"] == "not-loaded"
    assert rig.upstream.connects == []


def test_a_body_that_does_not_arrive_is_malformed_and_connects_nowhere():
    rig = Rig()
    outcome, sink = rig.send(body=b"{")
    assert decode(sink.data)[0]["code"] == "malformed"
    assert rig.upstream.connects == []


def test_a_redirect_is_returned_as_it_was_and_followed_nowhere():
    response = FakeUpstreamResponse(
        302, [("Location", "https://second.example.net/x")], [b""]
    )
    rig = Rig(FakeUpstream(response))
    outcome, sink = rig.send()
    head, body, trailer = decode(sink.data)
    assert head["status"] == 302
    assert head["headers"] == {"Location": "https://second.example.net/x"}
    assert len(rig.upstream.connects) == 1
    assert outcome.result == "ok"


def test_an_upstream_error_status_is_an_answer_not_a_code():
    rig = Rig(FakeUpstream(FakeUpstreamResponse(503, [], [b"down"])))
    head, body, trailer = decode(rig.send()[1].data)
    assert (head["status"], body, trailer) == (503, b"down", {"result": "ok"})


def test_framing_and_cookie_headers_from_the_upstream_are_not_relayed():
    response = FakeUpstreamResponse(
        200,
        [
            ("Transfer-Encoding", "chunked"),
            ("Content-Length", "5"),
            ("Connection", "close"),
            ("Set-Cookie", "a=b"),
            ("X-Request-Id", "r1"),
            ("X-Multi", "one"),
            ("x-multi", "two"),
        ],
        [b"hello"],
    )
    head = decode(Rig(FakeUpstream(response)).send()[1].data)[0]
    assert head["headers"] == {"X-Request-Id": "r1", "X-Multi": "one", "x-multi": "two"}


def test_a_compressed_answer_is_upstream_encoding():
    response = FakeUpstreamResponse(200, [("Content-Encoding", "gzip")], [b"\x1f\x8b"])
    outcome, sink = Rig(FakeUpstream(response)).send()
    assert decode(sink.data)[0] == {"ok": False, "code": "upstream-encoding"}
    assert outcome.result == "upstream-encoding"


@pytest.mark.parametrize("value", ["identity", "Identity", ""])
def test_an_identity_encoding_is_passed(value):
    response = FakeUpstreamResponse(200, [("Content-Encoding", value)], [b"ok"])
    assert decode(Rig(FakeUpstream(response)).send()[1].data)[1] == b"ok"


def test_answer_headers_over_the_bounds_are_a_limit():
    many = [(f"X-{i}", "v") for i in range(33)]
    outcome, sink = Rig(FakeUpstream(FakeUpstreamResponse(200, many, [b""]))).send()
    assert decode(sink.data)[0]["code"] == "limit"
    long_value = [("X-Long", "v" * 8193)]
    outcome, sink = Rig(
        FakeUpstream(FakeUpstreamResponse(200, long_value, [b""]))
    ).send()
    assert decode(sink.data)[0]["code"] == "limit"


# ---------------------- the credential does not come back -------------------


def forms_for_handler() -> Dict[str, bytes]:
    return encodings_of(KEY.encode(), 0, 0)


@pytest.mark.parametrize("name", list(forms_for_handler()))
def test_a_form_echoed_in_a_body_aborts_with_reflected_and_is_not_sent(name):
    echo = forms_for_handler()[name]
    response = FakeUpstreamResponse(200, [], [b"before ", echo, b" after"])
    outcome, sink = Rig(FakeUpstream(response)).send()
    assert outcome.result == "reflected"
    assert echo not in sink.data
    assert KEY.encode() not in sink.data
    head, body, trailer = decode(sink.data)
    assert trailer == {"result": "reflected"}
    assert echo not in body


@pytest.mark.parametrize("name", list(forms_for_handler()))
def test_a_form_echoed_across_a_chunk_boundary_aborts_before_any_of_it_is_sent(name):
    echo = forms_for_handler()[name]
    for at in range(1, len(echo)):
        response = FakeUpstreamResponse(200, [], [b"x " + echo[:at], echo[at:] + b" y"])
        outcome, sink = Rig(FakeUpstream(response)).send()
        assert outcome.result == "reflected", (name, at)
        assert echo not in sink.data
        assert echo[: min(len(echo), 8)] not in sink.data or name == "percent"


@pytest.mark.parametrize("name", ["exact", "b64", "hex-lower", "json"])
def test_a_form_echoed_in_a_header_is_reflected_and_no_answer_is_streamed(name):
    echo = forms_for_handler()[name].decode()
    response = FakeUpstreamResponse(200, [("X-Echo", echo)], [b"body"])
    outcome, sink = Rig(FakeUpstream(response)).send()
    assert decode(sink.data)[0] == {"ok": False, "code": "reflected"}
    assert echo.encode() not in sink.data


def test_a_form_echoed_in_the_reason_phrase_is_reflected():
    response = FakeUpstreamResponse(200, [], [b"x"], reason=KEY)
    outcome, sink = Rig(FakeUpstream(response)).send()
    assert decode(sink.data)[0]["code"] == "reflected"


def test_the_key_never_appears_in_the_audit_line_or_the_log():
    echo = forms_for_handler()["exact"]
    rig = Rig(FakeUpstream(FakeUpstreamResponse(200, [], [echo])))
    rig.send(header(path="/v1/x?secret=1&token=abc"))
    assert rig.lines and all(KEY not in line for line in rig.lines)
    assert all("secret=1" not in line and "token=abc" not in line for line in rig.lines)


# ----------------------------------- limits ---------------------------------


def test_a_response_over_the_limit_is_a_limit_and_stops_there():
    small = cfg.ProxyLimits(response_bytes=8)
    response = FakeUpstreamResponse(200, [], [b"12345", b"67890", b"more"])
    rig = Rig(FakeUpstream(response), config=proxy_config(limits=small))
    outcome, sink = rig.send()
    assert outcome.result == "limit"
    assert decode(sink.data)[2] == {"result": "limit"}
    assert response.closed and rig.upstream.closed == 1


def test_a_connect_that_hangs_is_a_limit():
    rig = Rig(FakeUpstream(connect_error=TimeoutError()))
    outcome, sink = rig.send()
    assert decode(sink.data)[0] == {"ok": False, "code": "limit"}


def test_an_upstream_that_sends_no_byte_is_a_limit():
    rig = Rig(FakeUpstream(send_error=TimeoutError()))
    assert decode(rig.send()[1].data)[0]["code"] == "limit"


def test_an_upstream_that_goes_silent_mid_answer_is_a_limit_and_released():
    response = FakeUpstreamResponse(200, [], [b"a"], read_error=None)
    calls = {"n": 0}

    def silent(n):
        calls["n"] += 1
        if calls["n"] > 1:
            raise TimeoutError()

    response = FakeUpstreamResponse(200, [], [b"a", b"b"], on_read=silent)
    outcome, sink = Rig(FakeUpstream(response)).send()
    head, body, trailer = decode(sink.data)
    assert (body, trailer) == (b"a", {"result": "limit"})


def test_a_response_that_outlasts_the_total_time_is_a_limit():
    clock = FakeClock()
    response = FakeUpstreamResponse(
        200, [], [b"a", b"b", b"c"], on_read=lambda n: clock.advance(400)
    )
    outcome, sink = Rig(FakeUpstream(response), clock=clock).send()
    head, body, trailer = decode(sink.data)
    assert trailer == {"result": "limit"}
    assert outcome.result == "limit"


def test_a_connected_client_that_stops_reading_is_cut_off_at_the_write_deadline():
    sink = RecordingSink()
    sink.fail_after = 1
    response = FakeUpstreamResponse(200, [], [b"a", b"b", b"c"])
    rig = Rig(FakeUpstream(response))
    outcome, _ = rig.send(sink=sink)
    assert outcome.result == "limit"
    assert response.closed and rig.upstream.closed == 1
    assert set(sink.deadlines) == {px.WRITE_SECONDS} == {30.0}


def test_a_client_that_closes_the_pipe_closes_the_upstream():
    sink = RecordingSink()
    sink.fail_after = 1
    sink.error = BrokenPipeError()
    response = FakeUpstreamResponse(200, [], [b"a", b"b"])
    rig = Rig(FakeUpstream(response))
    outcome, _ = rig.send(sink=sink)
    assert outcome.result == "client-closed"
    assert response.closed and rig.upstream.closed == 1


def test_a_response_broken_off_mid_stream_is_upstream_unreachable():
    response = FakeUpstreamResponse(200, [], [b"a"], read_error=ConnectionResetError())
    outcome, sink = Rig(FakeUpstream(response)).send()
    assert decode(sink.data)[2] == {"result": "upstream-unreachable"}


def test_a_refused_connection_is_upstream_unreachable_and_a_tls_failure_is_upstream_tls():
    import ssl

    refused = Rig(FakeUpstream(connect_error=ConnectionRefusedError()))
    assert decode(refused.send()[1].data)[0]["code"] == "upstream-unreachable"
    bad = Rig(FakeUpstream(connect_error=ssl.SSLCertVerificationError("bad")))
    assert decode(bad.send()[1].data)[0]["code"] == "upstream-tls"
    tls_on_send = Rig(FakeUpstream(send_error=ssl.SSLError("alert")))
    assert decode(tls_on_send.send()[1].data)[0]["code"] == "upstream-tls"


def test_the_request_rate_is_limited_per_service_and_released_resources_stay_free():
    small = cfg.ProxyLimits(per_service_per_minute=2)
    rig = Rig(config=proxy_config(limits=small))
    codes = []
    for _ in range(3):
        rig.upstream.response = FakeUpstreamResponse(200, [], [b"x"])
        outcome, sink = rig.send()
        codes.append(outcome.result)
    assert codes == ["ok", "ok", "limit"]
    # The other service has its own minute.
    assert rig.send(header(service="beta"))[0].result == "ok"


def test_the_hourly_total_is_limited_across_services():
    small = cfg.ProxyLimits(per_hour=2)
    rig = Rig(config=proxy_config(limits=small))
    results = []
    for service in ("alpha", "beta", "alpha"):
        rig.upstream.response = FakeUpstreamResponse(200, [], [b"x"])
        results.append(rig.send(header(service=service))[0].result)
    assert results == ["ok", "ok", "limit"]


def test_upstream_slots_are_eight_at_once_and_four_to_a_tool():
    slots = px.Slots(8, 4)
    assert [slots.acquire("a") for _ in range(5)] == [True] * 4 + [False]
    assert [slots.acquire("b") for _ in range(5)] == [True] * 4 + [False]
    slots.release("a")
    assert slots.acquire("a") is True
    assert slots.acquire("c") is False  # eight in use


def test_a_request_with_no_free_slot_is_a_limit_and_one_tool_cannot_take_them_all():
    rig = Rig()
    for _ in range(4):
        assert rig.handler._slots.acquire("tool")
    outcome, sink = rig.send(tool="tool")
    assert decode(sink.data)[0]["code"] == "limit"
    assert rig.upstream.connects == []
    # Another tool is still served meanwhile.
    assert rig.send(tool="other")[0].result == "ok"


def test_the_slot_is_released_after_each_request_even_on_failure():
    rig = Rig(FakeUpstream(connect_error=ConnectionRefusedError()))
    for _ in range(10):
        rig.send()
    assert rig.handler._slots.acquire("tool")


def test_an_audit_line_names_what_happened_and_nothing_secret():
    rig = Rig()
    rig.send(header(path="/v1/things?token=SHOULDNOTSHOW"))
    (line,) = rig.lines
    assert line.startswith(
        "audit T service=alpha pid=77 ppid=0 mode=proxy tool=tool method=POST "
    )
    assert "host=api.example.com path=/v1/things status=200 req=2 resp=5" in line
    assert line.endswith("result=ok session=-")
    assert "SHOULDNOTSHOW" not in line and "Authorization" not in line


def test_the_audit_line_of_a_refused_request_shows_no_hostile_text():
    rig = Rig()
    rig.send(header(service="x\nresult=ok", method="BAD", path="/a\r\nb"))
    (line,) = rig.lines
    assert "\n" not in line and "\r" not in line
    assert "service=- " in line and "method=- " in line and "path=- " in line
    assert line.endswith("result=unknown-service session=-")


def test_the_closed_list_of_codes_is_the_documented_one():
    assert px.WINDOWS_CODES == (
        "unknown-service",
        "not-loaded",
        "peer-refused",
        "rate-limited",
        "expired",
        "malformed",
        "proxy-only",
        "upstream-unreachable",
        "upstream-tls",
        "upstream-encoding",
        "limit",
        "reflected",
        "busy",
    )


def test_a_repeated_header_name_in_another_case_is_refused():
    h = header(headers={"Accept": "a/b", "accept": "c/d"})
    assert refusal_of(proxy_config(), h).reason == "a header is repeated"


def test_a_request_body_that_drips_just_inside_the_idle_limit_is_cut_off_in_total():
    clock = FakeClock()
    source = ScriptedSource(b"x" * 100, drip=True, clock=clock, seconds_per_read=100.0)
    stream = px.Stream(source, clock)
    with pytest.raises(px.Malformed, match="took too long"):
        stream.read_exact(100, 120.0, total=900.0)


def test_a_handler_refuses_a_body_that_does_not_arrive_in_time():
    clock = FakeClock()
    rig = Rig(clock=clock)
    source = ScriptedSource(b"{" * 3, drip=True, clock=clock, seconds_per_read=500.0)
    sink = RecordingSink()
    stream = px.Stream(source, clock)
    rig.handler.handle(header(body_len=3), stream, sink, tool="t", pid=1)
    assert decode(sink.data)[0] == {"ok": False, "code": "malformed"}
    assert rig.upstream.connects == []


def test_a_body_read_never_waits_past_what_is_left_of_the_total_time():
    clock = FakeClock()
    source = ScriptedSource(b"abcd", drip=True)
    px.Stream(source, clock).read_exact(4, 120.0, total=3.0)
    assert max(source.timeouts) <= 3.0


def test_an_upstream_read_is_bounded_by_the_time_left_in_total():
    small = cfg.ProxyLimits(total_seconds=7, idle_seconds=120)
    response = FakeUpstreamResponse(200, [], [b"a", b"b"])
    Rig(FakeUpstream(response), config=proxy_config(limits=small)).send()
    assert response.waits and max(response.waits) <= 7


def test_an_answer_header_line_over_the_bound_is_a_limit_not_an_unreadable_answer():
    # 32 headers of 8000 characters each stay inside every per-header bound.
    big = [(f"X-{i}", "v" * 8000) for i in range(32)]
    outcome, sink = Rig(FakeUpstream(FakeUpstreamResponse(200, big, [b""]))).send()
    assert decode(sink.data)[0] == {"ok": False, "code": "limit"}


def test_common_percent_encoders_with_different_bare_sets_are_all_forms():
    key = b"k~!*'()/+=v"
    text = key.decode()
    forms = px.encoded_forms(key)
    for safe in ("", "!*'()", "!*'()~"):
        assert urllib.parse.quote(text, safe=safe).encode() in forms
    assert urllib.parse.quote_plus(text).encode() in forms


def test_a_key_percent_encoded_the_way_a_browser_does_is_reflected_in_a_body():
    key = KEY.replace("sentinel", "k+/=")
    echo = urllib.parse.quote(key, safe="!*'()").encode()
    rig = Rig(FakeUpstream(FakeUpstreamResponse(200, [], [echo])))
    rig.table.load("alpha", key.encode())
    outcome, sink = rig.send()
    assert outcome.result == "reflected"


class StallingUpstream(FakeUpstream):
    """An upstream whose send blocks until the connection is closed under it."""

    def __init__(self) -> None:
        super().__init__()
        self.release = __import__("threading").Event()

    def send(self, method, path, headers, body):
        self.release.wait(5)
        raise ConnectionResetError()

    def close(self) -> None:
        super().close()
        self.release.set()


def test_an_upstream_that_drips_inside_the_idle_limit_still_ends_at_the_total_time():
    quick = cfg.ProxyLimits(total_seconds=0.2, idle_seconds=120)
    rig = Rig(StallingUpstream(), config=proxy_config(limits=quick))
    started = __import__("time").monotonic()
    outcome, sink = rig.send()
    assert __import__("time").monotonic() - started < 3
    assert decode(sink.data)[0] == {"ok": False, "code": "limit"}
    assert outcome.result == "limit"


# ------------------------- the watchdog against the total --------------------


class FakeTimer:
    """A watchdog that is recorded instead of run, so a test can fire it by hand."""

    created: List["FakeTimer"] = []

    def __init__(self, interval, function, args=None, kwargs=None) -> None:
        self.interval = interval
        self.function = function
        self.args = args or ()
        self.kwargs = kwargs or {}
        self.daemon = False
        self.started = False
        self.cancelled = False
        FakeTimer.created.append(self)

    def start(self) -> None:
        self.started = True

    def cancel(self) -> None:
        self.cancelled = True

    def fire(self) -> None:
        self.function(*self.args)


@pytest.fixture
def timers(monkeypatch):
    """Patches threading.Timer in the module under test; hands back what it made."""
    FakeTimer.created = []
    monkeypatch.setattr(px.threading, "Timer", FakeTimer)
    return FakeTimer.created


class RecordingConnector(FakeUpstream):
    """A connector that records the limits it got and how many timers existed then."""

    def __init__(self, clock, response=None) -> None:
        super().__init__(response)
        self.clock = clock
        self.seen_limits = None
        self.timers_then = -1

    def __call__(self, proxy, address, limits):  # type: ignore[no-untyped-def]
        self.seen_limits = limits
        self.timers_then = len(FakeTimer.created)
        self.clock.advance(50)
        return super().__call__(proxy, address, limits)


def test_the_watchdog_is_made_before_the_connector_with_the_time_left(timers):
    # The whole upstream call, connector and TLS included, ends by the total time:
    # the watchdog is set to what is left, before the connector can spend any of it.
    clock = FakeClock()
    limits = cfg.ProxyLimits(total_seconds=60, connect_seconds=10)
    upstream = RecordingConnector(clock)
    rig = Rig(upstream, config=proxy_config(limits=limits), clock=clock)
    rig.send()
    assert upstream.timers_then == 1
    assert timers[0].interval == 60
    # The connector's own cap is the smaller of its connect limit and the total.
    assert upstream.seen_limits.connect_seconds == min(10, 60)
    assert all(timer.interval <= 60 for timer in timers)


def test_a_read_after_a_slow_connector_waits_only_the_time_left():
    # The connector spent 50 of the 60 total seconds, so the first upstream read
    # waits only for what is left, never a fresh idle or total.
    clock = FakeClock()
    limits = cfg.ProxyLimits(total_seconds=60, connect_seconds=10, idle_seconds=120)
    response = FakeUpstreamResponse(200, [], [b"a", b"b"])
    upstream = RecordingConnector(clock, response)
    rig = Rig(upstream, config=proxy_config(limits=limits), clock=clock)
    rig.send()
    assert response.waits
    assert max(response.waits) <= 10


def test_a_total_that_passes_during_setup_is_a_limit_and_closes_the_connection(timers):
    # If the total runs out while the connector is still setting up, the watchdog
    # fires, nothing is sent and the call is answered with the limit code.
    clock = FakeClock()
    limits = cfg.ProxyLimits(total_seconds=60, connect_seconds=10)

    class SlowSetup(FakeUpstream):
        def __call__(self, proxy, address, got):  # type: ignore[no-untyped-def]
            clock.advance(100)
            if FakeTimer.created:
                FakeTimer.created[0].fire()
            return super().__call__(proxy, address, got)

    upstream = SlowSetup()
    rig = Rig(upstream, config=proxy_config(limits=limits), clock=clock)
    outcome, sink = rig.send()
    assert decode(sink.data)[0] == {"ok": False, "code": "limit"}
    assert outcome.result == "limit"
    assert upstream.closed >= 1
    assert upstream.sent == []


def test_a_send_blocked_in_the_handshake_is_cut_by_the_watchdog_not_by_the_fakes_close(
    timers,
):
    # A reset during the handshake counts as the watchdog's cut only because the
    # watchdog fired; the fake's own close does nothing that could set the flag.
    clock = FakeClock()
    limits = cfg.ProxyLimits(total_seconds=60, connect_seconds=10)

    class BlockedSend(FakeUpstream):
        def send(self, method, path, headers, body):  # type: ignore[no-untyped-def]
            clock.advance(100)
            if FakeTimer.created:
                FakeTimer.created[0].fire()
            raise ConnectionResetError()

        def close(self) -> None:
            pass  # releases nothing

    rig = Rig(BlockedSend(), config=proxy_config(limits=limits), clock=clock)
    outcome, sink = rig.send()
    assert decode(sink.data)[0]["code"] == "limit"
    assert outcome.result == "limit"


@pytest.mark.parametrize("error", [ssl.SSLError("handshake"), ConnectionResetError()])
def test_an_upstream_error_after_the_total_deadline_is_still_a_limit_not_a_tls_or_unreachable(
    timers, error
):
    # The clock has already run past the total time when the upstream call
    # raises, but the watchdog never fired: the outcome must still be the
    # limit cut, not the error's own label.
    clock = FakeClock()
    limits = cfg.ProxyLimits(total_seconds=60, connect_seconds=10)

    class LateFailure(FakeUpstream):
        def send(self, method, path, headers, body):  # type: ignore[no-untyped-def]
            clock.advance(100)
            raise error

    rig = Rig(LateFailure(), config=proxy_config(limits=limits), clock=clock)
    outcome, sink = rig.send()
    assert outcome.result == "limit"
    assert decode(sink.data)[0] == {"ok": False, "code": "limit"}


@pytest.mark.parametrize("error", [ssl.SSLError("handshake"), ConnectionResetError()])
def test_a_connector_error_after_the_total_deadline_is_still_a_limit_not_a_tls_or_unreachable(
    timers, error
):
    # The same must hold when the connector itself raises after the total
    # time has passed and the watchdog did not fire.
    clock = FakeClock()
    limits = cfg.ProxyLimits(total_seconds=60, connect_seconds=10)

    class LateFailingConnector(FakeUpstream):
        def __call__(self, proxy, address, got):  # type: ignore[no-untyped-def]
            clock.advance(100)
            raise error

    rig = Rig(LateFailingConnector(), config=proxy_config(limits=limits), clock=clock)
    outcome, sink = rig.send()
    assert outcome.result == "limit"
    assert decode(sink.data)[0] == {"ok": False, "code": "limit"}


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (ssl.SSLError("handshake"), "upstream-tls"),
        (ConnectionResetError(), "upstream-unreachable"),
    ],
)
def test_the_same_upstream_errors_before_the_total_deadline_keep_their_labels(
    timers, error, code
):
    # The control: with the clock not advanced, the error is still labelled
    # by its own kind, so the fix cannot relabel every upstream failure.
    limits = cfg.ProxyLimits(total_seconds=60, connect_seconds=10)

    class FailingUpstream(FakeUpstream):
        def send(self, method, path, headers, body):  # type: ignore[no-untyped-def]
            raise error

    rig = Rig(FailingUpstream(), config=proxy_config(limits=limits))
    outcome, sink = rig.send()
    assert outcome.result != "limit"
    assert decode(sink.data)[0]["code"] == code


def test_a_read_that_drips_inside_the_idle_limit_ends_at_the_total_time():
    # Chunks one idle limit apart never add up past the total time.
    clock = FakeClock()
    limits = cfg.ProxyLimits(total_seconds=100, idle_seconds=30)
    response = FakeUpstreamResponse(
        200, [], [b"x"] * 50, on_read=lambda n: clock.advance(20)
    )
    rig = Rig(FakeUpstream(response), config=proxy_config(limits=limits), clock=clock)
    outcome, sink = rig.send()
    assert outcome.result == "limit"
    assert response.reads <= 6
    assert all(wait <= 30 for wait in response.waits)
    assert all(wait <= 100 for wait in response.waits)


# --------------- the reflection scan reads percent escapes back --------------
# A body echoes a key the way the client sent it: percent-escaped, with the
# escape digits in either case and, from some encoders, a plus standing for a
# space. The scan must decode those forms before looking, so these cases cover
# upper and lower hex digits, escapes of ordinary letters, and the plus form.

PERCENT_CASES = [
    (b"A/b-secret-key", b"A%2fb-secret-key"),
    (b"A/b+c=d-secret", b"A%2fb%2Bc%3dd-secret"),
    (b"abc-sentinel-key", b"a%62c-sentinel-key"),
    (b"abj-sentinel-key", b"ab%6a-sentinel-key"),
    (b"abj-sentinel-key", b"ab%6A-sentinel-key"),
    (b"ab cd-secret", b"ab+cd-secret"),
]


@pytest.mark.parametrize(("key", "echo"), PERCENT_CASES)
def test_a_mixed_case_or_partly_escaped_percent_form_is_caught_by_check(key, echo):
    # The framing shows the form sits whole inside the data, not across chunks.
    with pytest.raises(px.Reflected):
        px.ReflectionScanner(key).check(b"<<" + echo + b">>")


@pytest.mark.parametrize(("key", "echo"), PERCENT_CASES)
def test_a_mixed_case_or_partly_escaped_percent_form_is_reflected_in_a_body(key, echo):
    rig = Rig(FakeUpstream(FakeUpstreamResponse(200, [], [echo])))
    rig.table.load("alpha", key)
    outcome, sink = rig.send()
    assert outcome.result == "reflected"


@pytest.mark.parametrize(("key", "echo"), PERCENT_CASES)
def test_a_percent_form_split_at_every_offset_is_caught_unsent(key, echo):
    # The scan reads percent escapes back, so the decoded view of the echo is
    # the key itself: a split at any offset must be caught before a byte of
    # the decoded key or of its escaped form leaves.
    message = b"lead " + echo + b" tail"
    for at in range(1, len(message)):
        sent, verdict = split_feed(key, message, at)
        assert verdict == "reflected", at
        assert echo not in sent and key not in sent, at


def test_a_split_escape_is_held_back_from_its_percent_sign():
    # While an escape can still complete, its percent sign stays unsent: the
    # held-back tail covers the percent-decoded view, so a split escape is
    # never led by an already-delivered "%".
    key, echo = b"A/b-secret-key", b"A%2fb-secret-key"
    message = b"lead " + echo + b" tail"
    for at in (message.index(b"%") + 1, message.index(b"%2") + 2):
        scanner = px.ReflectionScanner(key)
        assert b"%" not in scanner.scan(message[:at]), at


def test_a_clean_stream_with_escapes_of_other_bytes_passes_whole():
    # Escapes of bytes the key never holds, plus a plus standing for a space,
    # decode to bytes that match no form: a clean body must come out exactly
    # as it went in, held back for nothing.
    scanner = px.ReflectionScanner(b"A/b-secret-key")
    sent = scanner.scan(b"a%41b+c%7e") + scanner.finish()
    assert sent == b"a%41b+c%7e"


def test_a_flood_of_percent_signs_is_held_to_a_bounded_tail():
    # A flood of "%" can never complete an escape that leads to the key, so
    # what is held back stays a small tail, not the whole flood.
    scanner = px.ReflectionScanner(b"A/b-secret-key")
    scanner.scan(b"%" * 10000)
    assert len(scanner.finish()) < 3 * 14 + 3


# --------------- the watchdog against a real, never-ending handshake ---------


def test_a_tls_handshake_that_keeps_receiving_bytes_is_cut_at_the_total_time():
    import dataclasses
    import socket
    import threading
    import time

    # A loopback listener that accepts and then dribbles TLS-like bytes stands
    # in for a stalled handshake that still sends: bytes keep arriving, so no
    # read timeout trips, and only the total-time watchdog can end the call.
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    held: List[socket.socket] = []
    drips: List[threading.Thread] = []
    accepting = threading.Event()

    def accept_and_drip() -> None:
        accepting.set()
        while True:
            try:
                conn = listener.accept()[0]
            except OSError:
                return
            held.append(conn)

            def drip_bytes(sock: socket.socket) -> None:
                # First send a valid-looking TLS record header declaring a
                # large body (handshake record, TLS 1.2, length 4096) so the
                # client's TLS layer waits for the body instead of failing on
                # a run of 0x16 bytes. Then keep one filler byte flowing every
                # 0.1 s so the socket's own read timeout never fires; only
                # the watchdog can end the call.
                try:
                    sock.sendall(b"\x16\x03\x03\x10\x00")
                except OSError:
                    return
                for _ in range(80):
                    try:
                        sock.sendall(b"\x00")
                    except OSError:
                        return
                    time.sleep(0.1)

            drip = threading.Thread(target=drip_bytes, args=(conn,), daemon=True)
            drip.start()
            drips.append(drip)

    acceptor = threading.Thread(target=accept_and_drip, daemon=True)
    acceptor.start()
    accepting.wait(1)
    try:
        base = proxy_config(
            limits=cfg.ProxyLimits(
                total_seconds=0.5, connect_seconds=5, idle_seconds=120
            )
        )
        proxies = dict(base.proxies)
        proxies["alpha"] = dataclasses.replace(proxies["alpha"], port=port)
        config = dataclasses.replace(base, proxies=proxies)
        table = KeyTable()
        table.load("alpha", KEY.encode())
        lines: List[str] = []
        handler = px.ProxyHandler(
            config,
            table,
            connector=lambda proxy, address, limits: px.HttpsConnection(
                proxy, "127.0.0.1", limits
            ),
            resolver=lambda host, port: ["93.184.216.34"],
            log=lines.append,
            stamp=lambda: "T",
        )
        sink = RecordingSink()
        stream = px.Stream(ScriptedSource(b"{}"), time.monotonic)
        started = time.monotonic()
        outcome = handler.handle(header(), stream, sink, tool="tool", pid=77)
        took = time.monotonic() - started
    finally:
        listener.close()
        for conn in held:
            conn.close()
    assert took < 1.5, took
    assert outcome.result == "limit"
    assert decode(sink.data)[0] == {"ok": False, "code": "limit"}


def test_a_connection_closed_before_it_connects_never_reaches_the_upstream():
    import socket
    import threading

    # A connection the watchdog already closed must not dial the upstream at
    # all: send() raises OSError from its own close and the listener sees
    # nothing.
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    accepted: List[int] = []

    def accept_and_count() -> None:
        while True:
            try:
                conn = listener.accept()[0]
            except OSError:
                return
            accepted.append(1)
            conn.close()

    acceptor = threading.Thread(target=accept_and_count, daemon=True)
    acceptor.start()
    try:
        proxy = cfg.ProxyService(
            host="api.example.com",
            port=port,
            header="Authorization",
            value_format="Bearer {key}",
            pass_headers=(),
        )
        connection = px.HttpsConnection(
            proxy,
            "127.0.0.1",
            cfg.ProxyLimits(total_seconds=5, connect_seconds=2, idle_seconds=5),
        )
        connection.close()
        with pytest.raises(OSError):
            connection.send("GET", "/", [("Accept", "x")], b"")
        acceptor.join(0.3)
        assert accepted == []
    finally:
        listener.close()


def test_a_connect_that_uses_most_of_the_total_leaves_the_handshake_only_the_rest(
    monkeypatch,
):
    import socket
    import threading
    import time

    # A connect that spends 0.4 s of a 0.6 s total leaves only the rest for the
    # TLS handshake: with a server that keeps bytes flowing, the handshake's
    # own socket timeout, held to the remaining time, is the only thing that
    # can end it. Code that hands the handshake a fresh connect-limit timeout
    # instead takes about 5 seconds here.
    real_create_connection = socket.create_connection

    def slow_create_connection(*args, **kwargs):
        time.sleep(0.4)
        return real_create_connection(*args, **kwargs)

    monkeypatch.setattr(px.socket, "create_connection", slow_create_connection)

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    held: List[socket.socket] = []
    accepting = threading.Event()

    def accept_and_drip() -> None:
        accepting.set()
        while True:
            try:
                conn = listener.accept()[0]
            except OSError:
                return
            held.append(conn)

            def drip_bytes(sock: socket.socket) -> None:
                # A valid-looking TLS record header declaring a large body,
                # then one filler byte every 0.1 s, so no read timeout trips
                # and only the held time can end the handshake.
                try:
                    sock.sendall(b"\x16\x03\x03\x10\x00")
                except OSError:
                    return
                for _ in range(80):
                    try:
                        sock.sendall(b"\x00")
                    except OSError:
                        return
                    time.sleep(0.1)

            drip = threading.Thread(target=drip_bytes, args=(conn,), daemon=True)
            drip.start()

    acceptor = threading.Thread(target=accept_and_drip, daemon=True)
    acceptor.start()
    accepting.wait(1)
    proxy = cfg.ProxyService(
        host="api.example.com",
        port=port,
        header="Authorization",
        value_format="Bearer {key}",
        pass_headers=(),
    )
    connection = px.HttpsConnection(
        proxy,
        "127.0.0.1",
        cfg.ProxyLimits(total_seconds=0.6, connect_seconds=5, idle_seconds=5),
    )
    try:
        started = time.monotonic()
        with pytest.raises(OSError):
            connection.send("GET", "/", [("Accept", "x")], b"")
        took = time.monotonic() - started
    finally:
        connection.close()
        listener.close()
        for conn in held:
            conn.close()
    assert took < 1.5, took
