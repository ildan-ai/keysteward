"""Relay tests for the ks-http-adapter example."""

import json
import socket

import pytest
from adapter_support import TOKEN, Running, load_adapter, read_log, write_standin

ALLOW = ["/v1/", "/other/v1/"]


@pytest.fixture
def setup(tmp_path, monkeypatch):
    mod = load_adapter()
    client = write_standin(tmp_path)
    log = tmp_path / "calls.jsonl"
    monkeypatch.setenv("STANDIN_LOG", str(log))
    for name in ("STANDIN_MODE", "STANDIN_HEAD", "STANDIN_BODY", "STANDIN_BODY_FILE"):
        monkeypatch.delenv(name, raising=False)
    return mod, client, log


def relay(setup, method, target, headers=None, body=None, client=None, **kw):
    mod, standin, log = setup
    with Running(mod, ALLOW, client or standin) as r:
        status, heads, data = r.request(method, target, headers, body, **kw)
    return status, heads, data, read_log(log)


def forwarded(argv):
    pairs = {}
    src = iter(argv)
    for item in src:
        if item == "--header":
            name, _, value = next(src).partition(":")
            pairs[name] = value
    return pairs


def test_service_is_fixed_and_headers_filtered(setup):
    headers = {
        "Host": "evil.example",
        "X-Service": "other",
        "Cookie": "c=" + "x" * 20,
        "content-type": "application/json",
        "accept": "application/json",
        "anthropic-version": "1",
        "X-Extra": "kept-out",
    }
    status, heads, data, log = relay(setup, "POST", "/other/v1/chat", headers, b"{")
    assert status == 200
    assert len(log) == 1
    argv = log[0]["argv"]
    assert argv[2] == "svc"
    sent = forwarded(argv)
    assert set(sent) == {"content-type", "accept", "anthropic-version"}
    assert sent == {
        "content-type": "application/json",
        "accept": "application/json",
        "anthropic-version": "1",
    }


@pytest.mark.parametrize(
    "method,ok",
    [
        ("GET", True),
        ("POST", True),
        ("PUT", False),
        ("DELETE", False),
        ("PATCH", False),
        ("HEAD", False),
        ("OPTIONS", False),
    ],
)
def test_allowed_methods(setup, method, ok):
    status, heads, data, log = relay(
        setup, method, "/v1/x", body=b"b" if method == "POST" else None
    )
    if ok:
        assert status == 200 and len(log) == 1
    else:
        assert status == 405 and heads.get("allow") == "GET, POST" and log == []


def test_post_body_arrives_byte_for_byte(setup):
    body = bytes(range(256)) * 4
    status, heads, data, log = relay(setup, "POST", "/v1/x", body=body)
    assert status == 200
    assert log[0]["stdin"].encode("latin-1") == body


def raw_request(r, payload):
    sock = socket.create_connection((r.host, r.port), timeout=10)
    try:
        sock.sendall(payload.encode())
        sock.shutdown(socket.SHUT_WR)
        resp = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            resp += chunk
        return resp
    finally:
        sock.close()


def bearer_head(r, extra=""):
    return f"Host: {r.host}\r\nAuthorization: Bearer {TOKEN}\r\n{extra}"


def test_post_without_content_length_gets_411(setup):
    mod, client, log = setup
    with Running(mod, ALLOW, client) as r:
        resp = raw_request(r, f"POST /v1/x HTTP/1.1\r\n{bearer_head(r)}\r\n\r\n")
    assert resp.startswith(b"HTTP/1.1 411")
    assert read_log(log) == []


def test_chunked_post_gets_411(setup):
    mod, client, log = setup
    with Running(mod, ALLOW, client) as r:
        resp = raw_request(
            r,
            f"POST /v1/x HTTP/1.1\r\n{bearer_head(r)}Transfer-Encoding: chunked\r\n\r\n",
        )
    assert resp.startswith(b"HTTP/1.1 411")
    assert read_log(log) == []


def test_oversize_body_gets_413_without_client(setup):
    mod, client, log = setup
    with Running(mod, ALLOW, client) as r:
        resp = raw_request(
            r,
            f"POST /v1/x HTTP/1.1\r\n{bearer_head(r)}Content-Length: {mod.MAX_BODY + 1}\r\n\r\n",
        )
    assert resp.startswith(b"HTTP/1.1 413")
    assert read_log(log) == []


def test_get_with_body_gets_400(setup):
    status, heads, data, log = relay(
        setup, "GET", "/v1/x", headers={"Content-Length": "5"}
    )
    assert status == 400 and log == []


def test_overlong_forwarded_header_gets_400(setup):
    status, heads, data, log = relay(
        setup, "GET", "/v1/x", headers={"accept": "a" * 257}
    )
    assert status == 400 and log == []


def test_relay_filters_response_headers_and_streams(setup, monkeypatch, tmp_path):
    body = b"0123456789abcdef" * 20000  # a few hundred KiB
    head = json.dumps(
        {
            "ok": True,
            "status": 429,
            "headers": {
                "content-type": "text/plain",
                "retry-after": "3",
                "set-cookie": "c=1",
                "x-internal": "zz",
            },
        }
    )
    monkeypatch.setenv("STANDIN_HEAD", head)
    # A file, not the environment: one variable is capped near 128 KiB.
    body_file = tmp_path / "body.bin"
    body_file.write_bytes(body)
    monkeypatch.setenv("STANDIN_BODY_FILE", str(body_file))
    status, heads, data, log = relay(setup, "GET", "/v1/x")
    assert status == 429
    assert heads.get("content-type") == "text/plain"
    assert heads.get("retry-after") == "3"
    assert "set-cookie" not in heads and "x-internal" not in heads
    assert data == body


@pytest.mark.parametrize("mode", ["fail11", "garbage", "missing"])
def test_client_failures_give_502(setup, tmp_path, monkeypatch, capfd, mode):
    monkeypatch.setenv("STANDIN_MODE", mode)
    if mode == "missing":
        status, heads, data, log = relay(
            setup, "GET", "/v1/x", client=tmp_path / "nope.py"
        )
    else:
        status, heads, data, log = relay(setup, "GET", "/v1/x")
    assert status == 502
    assert data == b"bad gateway"
    assert b"STANDIN-STDERR-MARKER" not in data
    seen = capfd.readouterr()
    # The client's own stderr is dropped, not passed on to the adapter's.
    assert "STANDIN-STDERR-MARKER" not in seen.out + seen.err


@pytest.mark.parametrize("status", [99, 600, '"x"'])
def test_bad_head_status_gives_502(setup, monkeypatch, status):
    monkeypatch.setenv("STANDIN_HEAD", json.dumps({"ok": True, "status": status}))
    status_code, heads, data, log = relay(setup, "GET", "/v1/x")
    assert status_code == 502
    assert data == b"bad gateway"


def test_late_failure_closes_connection_without_hanging(setup, monkeypatch):
    monkeypatch.setenv("STANDIN_MODE", "late-fail")
    mod, client, log = setup
    with Running(mod, ALLOW, client) as r:
        sock = socket.create_connection((r.host, r.port), timeout=10)
        sock.sendall(
            f"GET /v1/x HTTP/1.1\r\nHost: {r.host}\r\nAuthorization: Bearer {TOKEN}\r\n\r\n".encode()
        )
        chunks = []
        reset = False
        try:
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        except ConnectionResetError:
            reset = True
        except socket.timeout:
            raise AssertionError("connection stayed open past the client exit")
        finally:
            sock.close()
    # A cut-short answer must end in a reset, never in a clean close that looks
    # like a complete body.
    assert reset, b"".join(chunks)


def _raw(run, request: bytes) -> bytes:
    with socket.create_connection((run.host, run.port), timeout=10) as sock:
        sock.sendall(request)
        sock.shutdown(socket.SHUT_WR)
        out = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                return out
            out += chunk


def test_a_cut_short_body_is_never_forwarded(setup):
    mod, client, log = setup
    with Running(mod, ALLOW, client) as r:
        out = _raw(
            r,
            (
                f"POST /v1/x HTTP/1.1\r\nAuthorization: Bearer {TOKEN}\r\n"
                "Content-Length: 10\r\n\r\nabc"
            ).encode(),
        )
    assert out.startswith(b"HTTP/1.1 400")
    assert read_log(log) == []


@pytest.mark.parametrize("where", ["query", "content-type", "accept"])
def test_the_token_is_never_forwarded_upstream(setup, where):
    mod, client, log = setup
    target = "/v1/x?k=" + TOKEN if where == "query" else "/v1/x"
    headers = {} if where == "query" else {where: "x" + TOKEN}
    with Running(mod, ALLOW, client) as r:
        status, _, data = r.request("GET", target, headers)
        # Positive control: the same request without the token is served.
        ok, _, _ = r.request("GET", "/v1/x", {"accept": "text/plain"})
    assert (status, data) == (400, b"bad request")
    assert ok == 200
    assert [entry["argv"][3:] for entry in read_log(log)] == [
        ["GET", "/v1/x", "--header", "accept:text/plain"]
    ]


def test_an_encoded_copy_of_the_token_is_refused(setup):
    mod, client, log = setup
    encoded = "".join(f"%{byte:02x}" for byte in TOKEN.encode())
    with Running(mod, ALLOW, client) as r:
        status, _, _ = r.request("GET", "/v1/x?k=" + encoded)
        ok, _, _ = r.request("GET", "/v1/x?k=plain")
    assert status == 403
    assert ok == 200
    assert [entry["argv"][4] for entry in read_log(log)] == ["/v1/x?k=plain"]


def test_a_body_with_the_token_is_refused(setup):
    mod, client, log = setup
    with Running(mod, ALLOW, client) as r:
        status, _, data = r.request("POST", "/v1/x", body="a" + TOKEN + "b")
        ok, _, _ = r.request("POST", "/v1/x", body="plain")
    assert (status, data) == (400, b"bad request")
    assert ok == 200
    assert [entry["stdin"] for entry in read_log(log)] == ["plain"]


@pytest.mark.parametrize("line", ["{t}", "GET / {t}", "GET /v1/x?k={t} HTTP/9.9"])
def test_a_malformed_request_line_is_not_echoed(setup, line):
    mod, client, log = setup
    with Running(mod, ALLOW, client) as r:
        out = _raw(r, (line.format(t=TOKEN) + "\r\n\r\n").encode())
    # Positive control: the fixed body is there, so the reply was not dropped.
    assert b"bad request" in out, out
    assert TOKEN.encode() not in out
    assert read_log(log) == []
