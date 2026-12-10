"""Boundary tests for the local HTTP adapter example."""

import ast
import socket

import pytest
from adapter_support import (
    ADAPTER_PATH,
    TOKEN,
    Running,
    load_adapter,
    read_log,
    write_standin,
)

ALLOW = ["/v1/", "/exact"]
LOOPBACK_OK = ["127.0.0.1", "127.5.5.5", "::1"]
LOOPBACK_NO = [
    "localhost",
    "",
    "0.0.0.0",
    "::",
    "192.168.1.2",
    "10.0.0.1",
    "example.com",
    "127.0.0.1.evil.com",
]


@pytest.mark.parametrize("host", LOOPBACK_OK)
def test_is_loopback_true(host):
    assert load_adapter().is_loopback(host) is True


@pytest.mark.parametrize("host", LOOPBACK_NO)
def test_is_loopback_false(host):
    assert load_adapter().is_loopback(host) is False


@pytest.mark.parametrize(
    "kwargs",
    [
        {"host": "192.168.1.2"},
        {"host": "example.com"},
        {"host": ""},
        {"allow": []},
        {"allow": ["v1/"]},
        {"allow": ["/v1/?a"]},
        {"allow": ["/v1/%2e"]},
        {"allow": ["/v1/../x"]},
        {"allow": ["/v1 x"]},
        {"service": "-bad"},
        {"service": "bad name"},
        {"service": ""},
        {"token": "short"},
    ],
)
def test_make_server_refuses(kwargs, monkeypatch):
    module = load_adapter()
    bound = []
    monkeypatch.setattr(
        socket.socket,
        "bind",
        lambda self, addr: bound.append(addr) or (_ for _ in ()).throw(OSError),
    )
    params = {
        "host": "127.0.0.1",
        "port": 0,
        "service": "svc",
        "allow": ALLOW,
        "client": "unused",
        "token": TOKEN,
    }
    params.update(kwargs)
    with pytest.raises(ValueError):
        module.make_server(**params)
    assert bound == []  # no socket was ever created


def test_make_server_good_bind_is_loopback():
    module = load_adapter()
    server = module.make_server("127.0.0.1", 0, "svc", ALLOW, "unused", TOKEN)
    try:
        addr = server.server_address
        assert module.is_loopback(addr[0])
    finally:
        server.server_close()


def test_binding_looks_up_no_name(monkeypatch):
    module = load_adapter()

    def lookup(*args):
        raise AssertionError("a name was looked up")

    for name in ("getfqdn", "gethostbyaddr"):
        monkeypatch.setattr(socket, name, lookup)
    server = module.make_server("127.0.0.1", 0, "svc", ALLOW, "unused", TOKEN)
    server.server_close()


def _wrong_headers():
    off = TOKEN[:-1] + ("0" if TOKEN[-1] != "0" else "1")
    return {
        "empty": {"Authorization": ""},
        "one-char-off": {"Authorization": "Bearer " + off},
        "token-plus-x": {"Authorization": "Bearer " + TOKEN + "x"},
        "token-minus-last": {"Authorization": "Bearer " + TOKEN[:-1]},
        "uppercased": {"Authorization": "Bearer " + TOKEN.upper()},
        "bearer-wrong": {"Authorization": "Bearer canary-wrong-value"},
        "basic-right": {"Authorization": "Basic " + TOKEN},
    }


@pytest.fixture()
def running(tmp_path, monkeypatch):
    module = load_adapter()
    client = write_standin(tmp_path)
    log = tmp_path / "log.jsonl"
    monkeypatch.setenv("STANDIN_LOG", str(log))
    with Running(module, ALLOW, str(client)) as run:
        run.log = log
        run.module = module
        run.client = client
        yield run


@pytest.mark.parametrize("method", ["GET", "POST", "PUT"])
@pytest.mark.parametrize("case", [*_wrong_headers(), "no-token"])
def test_rejects_bad_token(running, case, method):
    run = running
    kwargs = (
        {"headers": {}} if case == "no-token" else {"headers": _wrong_headers()[case]}
    )
    status, headers, body = run.request(
        method, "/v1/x", token=None if case == "no-token" else TOKEN, **kwargs
    )
    assert status == 401
    assert body == b"unauthorized"
    blob = body + repr(headers).encode()
    assert TOKEN.encode() not in blob
    assert read_log(run.log) == []


def test_positive_control_good_token_is_logged(running, tmp_path):
    run = running
    status, _, _ = run.request("GET", "/v1/x", token=TOKEN)
    assert status == 200
    assert read_log(run.log) != []


def test_accepts_token_in_three_header_forms(running):
    run = running
    for auth in ("bearer", "x-api-key", "x-goog-api-key"):
        status, _, _ = run.request(
            "GET", "/v1/x", auth=auth, headers={"content-type": "application/json"}
        )
        assert status == 200
    entries = read_log(run.log)
    assert len(entries) == 3
    for entry in entries:
        argv = entry["argv"]
        assert argv[0] == str(run.client)
        assert TOKEN not in " ".join(argv)
        assert "Authorization" not in argv and "x-api-key" not in argv
        assert "x-goog-api-key" not in argv
        assert TOKEN not in entry["stdin"]
        assert argv[:5] == [str(run.client), "request", "svc", "GET", "/v1/x"]
        assert "--header" in argv
        assert any("content-type" in part for part in argv)


def test_forwarded_headers_exact_argv(running):
    run = running
    status, _, _ = run.request(
        "POST",
        "/v1/x",
        headers={"content-type": "application/json", "x-secret-header": "nope"},
        body="hello",
    )
    assert status == 200
    entry = read_log(run.log)[-1]
    argv = entry["argv"]
    assert argv == [
        argv[0],
        "request",
        "svc",
        "POST",
        "/v1/x",
        "--header",
        "content-type:application/json",
    ]
    assert "x-secret-header" not in " ".join(argv)
    assert entry["stdin"] == "hello"


class _RecordingHmac:
    def __init__(self, real):
        self.calls = []
        self._real = real

    def compare_digest(self, a, b):
        self.calls.append((a, b))
        return self._real(a, b)


def test_constant_time_compare_used(monkeypatch, tmp_path):
    module = load_adapter()
    real = module.hmac
    recorder = _RecordingHmac(real.compare_digest)
    monkeypatch.setattr(module, "hmac", recorder)
    client = write_standin(tmp_path)
    log = tmp_path / "log.jsonl"
    monkeypatch.setenv("STANDIN_LOG", str(log))
    with Running(module, ALLOW, str(client)) as run:
        bad = run.request("GET", "/v1/x", token="canary-not-it")
        good = run.request("GET", "/v1/x", token=TOKEN)
    assert bad[0] == 401 and good[0] != 401
    assert recorder.calls, "compare_digest was never called"
    assert read_log(log) != []  # positive control: good request reached the client
    for a, b in recorder.calls:
        assert isinstance(a, bytes) and isinstance(b, bytes)


class _Flagger(ast.NodeVisitor):
    def __init__(self):
        self.hits = []

    def visit_Compare(self, node):
        if any(
            isinstance(op, (ast.Eq, ast.NotEq, ast.In, ast.NotIn)) for op in node.ops
        ):
            for operand in [node.left, *node.comparators]:
                try:
                    text = ast.unparse(operand)
                except Exception:
                    text = ""
                if "token" in text.lower():
                    self.hits.append(text)
        self.generic_visit(node)


def _flagged(source: str) -> list[str]:
    tree = ast.parse(source)
    visitor = _Flagger()
    visitor.visit(tree)
    return visitor.hits


def test_ast_no_token_equality_in_module_source():
    source = ADAPTER_PATH.read_text()
    assert _flagged(source) == []


def test_ast_checker_self_test_flags_bad_snippets():
    assert _flagged("a == token\n") != []
    assert _flagged("token in x\n") != []
    assert _flagged("a == b\n") == []


PATH_CASES = [
    ("/v1/chat/completions", True),
    ("/v1/x?y=1", True),
    ("/exact", True),
    ("/exact?a=b", True),
    ("/v2/x", False),
    ("/v1", False),
    ("/exactly", False),
    ("/exact/more", False),
    ("/v1/../admin", False),
    ("/v1/./x", False),
    ("/v1//x", False),
    ("//v1/x", False),
    ("/v1/%2e%2e/x", False),
    ("/v1/a%2fb", False),
    ("/v1/x?k=%41", False),
    ("/v1/a\\b", False),
    ("/v1/x#frag", False),
    ("/v1/ x", False),
    ("/ v1/x", False),
    ("", False),
    ("v1/x", False),
    ("http://evil.example/v1/x", False),
]


@pytest.mark.parametrize("target,expected", PATH_CASES)
def test_path_allowed_table(target, expected):
    module = load_adapter()
    assert module.path_allowed(target, ALLOW) is expected


def _raw_status(run, target):
    """http.client refuses a space in a target, so write the request line."""
    with socket.create_connection((run.host, run.port), timeout=10) as sock:
        line = f"GET {target} HTTP/1.1\r\nAuthorization: Bearer {TOKEN}\r\n\r\n"
        sock.sendall(line.encode())
        return int(sock.recv(64).split()[1])


@pytest.mark.parametrize("target,expected", PATH_CASES)
def test_path_rule_over_http(running, target, expected):
    run = running
    if " " in target:
        status = _raw_status(run, target)
    else:
        status, _, _ = run.request("GET", target if target else "/", token=TOKEN)
    if expected:
        assert status != 403
    else:
        assert status in (403, 400)
    if not expected:
        assert read_log(run.log) == []
