"""The 0.2 client contract: typed errors, exit codes and the JSON error line.

Every failure keeps its frozen stderr text; what is new is a typed exception
with an exit code, and an opt-in single-line JSON error format.
"""

import inspect
import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from keysteward import cli, client, client_request, errors
from test_contract import GOLDEN, serve_one
from test_request_client import GOOD, SENTINEL, Stub, answer_bytes, run
from transport import socket_transport_only

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="the socket transport does not exist on Windows"
)

SERVICE = "ALPHA_API_KEY"


def raiser(exc):
    def boom(*args, **kwargs):
        raise exc

    return boom


class Out:
    """Standard output that records what is written and claims a tty or not."""

    def __init__(self, tty=False) -> None:
        self.tty = tty
        self.written = ""

    def write(self, text) -> None:
        self.written += text

    def flush(self) -> None:
        pass

    def isatty(self) -> bool:
        return self.tty


def fake_stdin(monkeypatch) -> None:
    monkeypatch.setattr(
        sys,
        "stdin",
        SimpleNamespace(buffer=io.BytesIO(b""), isatty=lambda: False),
        raising=False,
    )


def error_case(kind, verb="get"):
    """The error instance, its exit code and its frozen text, per kind."""
    unavailable = client.PROXY_ONLY if verb == "get" else client.REQUEST_REFUSED
    instances = {
        "failed": errors.ClientError("generic failure"),
        "not-running": errors.NotRunning(client.START_HINT),
        "refused": errors.Refused(
            "key broker refused the request (peer-refused)", "peer-refused"
        ),
        "no-usable-key": errors.NoUsableKey(
            GOLDEN["client_lines"]["not-loaded"], "not-loaded"
        ),
        "unreadable": errors.Unreadable("key broker sent an unreadable answer"),
        "answer-ended": errors.AnswerEnded(
            "key broker ended the answer (reflected)", "reflected"
        ),
        "unavailable": errors.Unavailable(unavailable),
    }
    exits = {
        "failed": 1,
        "not-running": 10,
        "refused": 11,
        "no-usable-key": 12,
        "unreadable": 13,
        "answer-ended": 14,
        "unavailable": 15,
    }
    exc = instances[kind]
    return exc, exits[kind]


ERROR_KINDS = (
    "failed",
    "not-running",
    "refused",
    "no-usable-key",
    "unreadable",
    "answer-ended",
    "unavailable",
)


# --------------------------- a. the error classes ---------------------------


@pytest.mark.parametrize("kind", ERROR_KINDS)
def test_each_client_error_class_carries_its_code_and_kind(kind):
    cls = {
        "failed": errors.ClientError,
        "not-running": errors.NotRunning,
        "refused": errors.Refused,
        "no-usable-key": errors.NoUsableKey,
        "unreadable": errors.Unreadable,
        "answer-ended": errors.AnswerEnded,
        "unavailable": errors.Unavailable,
    }[kind]
    exc = cls("boom", "some-code")
    assert isinstance(exc, errors.ClientError) and isinstance(exc, RuntimeError)
    assert exc.message == "boom" and str(exc) == "boom"
    assert exc.code == "some-code"
    assert exc.exit_code == error_case(kind)[1]
    assert exc.kind == kind


def test_a_client_error_code_defaults_to_none_and_the_message_is_the_text():
    exc = errors.ClientError("boom")
    assert exc.code is None and exc.message == "boom" and str(exc) == "boom"


def test_the_errors_all_list_is_exact():
    assert errors.__all__ == [
        "ClientError",
        "NotRunning",
        "Refused",
        "NoUsableKey",
        "Unreadable",
        "AnswerEnded",
        "Unavailable",
    ]


# ---------------------------- b. the API surface ----------------------------


def test_the_client_all_list_is_exact():
    assert client.__all__ == ["fetch"]


def test_the_client_request_all_list_is_exact():
    assert client_request.__all__ == ["Answer", "request"]


def test_every_exported_name_exists():
    for module in (client, client_request, errors):
        for name in module.__all__:
            assert hasattr(module, name), name


def test_the_fetch_signature_is_pinned():
    got = inspect.signature(client.fetch)
    assert list(got.parameters) == ["service"]


def test_the_request_signature_is_pinned():
    got = inspect.signature(client_request.request)
    assert list(got.parameters) == ["service", "method", "path", "headers", "body"]
    assert got.parameters["headers"].default is None
    assert got.parameters["body"].default == b""


def test_request_error_is_the_client_error():
    assert client_request.RequestError is errors.ClientError


def test_request_is_the_send_function_under_the_contract_name():
    assert client_request.request is client_request.send


# ------------------- c. fetch and request raise the subclass ------------------


@socket_transport_only
def test_fetch_with_no_broker_raises_not_running_with_the_start_hint(
    short_dir, monkeypatch
):
    monkeypatch.setenv("KEY_BROKER_SOCKET", str(short_dir / "none.sock"))
    with pytest.raises(errors.NotRunning) as caught:
        client.fetch(SERVICE)
    assert str(caught.value) == client.START_HINT
    assert caught.value.code is None and caught.value.exit_code == 10


REFUSAL_CODES = ("unknown-service", "peer-refused", "rate-limited", "malformed")


@socket_transport_only
@pytest.mark.parametrize("code", REFUSAL_CODES)
def test_fetch_raises_refused_with_the_broker_code(short_dir, monkeypatch, code):
    path = short_dir / "c.sock"
    serve_one(path, GOLDEN["answers"][code].encode())
    monkeypatch.setenv("KEY_BROKER_SOCKET", str(path))
    with pytest.raises(errors.Refused) as caught:
        client.fetch(SERVICE)
    assert caught.value.code == code
    assert caught.value.message == GOLDEN["client_lines"][code]
    assert caught.value.exit_code == 11


@socket_transport_only
@pytest.mark.parametrize("code", ["not-loaded", "expired"])
def test_fetch_raises_no_usable_key_with_the_code(short_dir, monkeypatch, code):
    path = short_dir / "c.sock"
    serve_one(path, GOLDEN["answers"][code].encode())
    monkeypatch.setenv("KEY_BROKER_SOCKET", str(path))
    with pytest.raises(errors.NoUsableKey) as caught:
        client.fetch(SERVICE)
    assert caught.value.code == code
    assert caught.value.message == GOLDEN["client_lines"][code]
    assert caught.value.exit_code == 12


@socket_transport_only
@pytest.mark.parametrize(
    "answer",
    [b"not json\n", b'{"ok": false, "code": "surprise"}\n'],
    ids=["not-json", "unknown-code"],
)
def test_fetch_raises_unreadable(short_dir, monkeypatch, answer):
    path = short_dir / "c.sock"
    serve_one(path, answer)
    monkeypatch.setenv("KEY_BROKER_SOCKET", str(path))
    with pytest.raises(errors.Unreadable) as caught:
        client.fetch(SERVICE)
    assert caught.value.code is None
    assert caught.value.message == GOLDEN["client_lines"]["unreadable"]
    assert caught.value.exit_code == 13


@socket_transport_only
def test_request_with_no_broker_raises_not_running(short_dir, monkeypatch):
    monkeypatch.setenv("KEY_BROKER_SOCKET", str(short_dir / "none.sock"))
    with pytest.raises(errors.NotRunning) as caught:
        client_request.request(SERVICE, "GET", "/x")
    assert str(caught.value) == client.START_HINT
    assert caught.value.exit_code == 10


@socket_transport_only
@pytest.mark.parametrize("code", REFUSAL_CODES)
def test_request_raises_refused_with_the_broker_code(short_dir, monkeypatch, code):
    path = short_dir / "broker.sock"
    handle = Stub(path, GOLDEN["answers"][code].encode())
    monkeypatch.setenv("KEY_BROKER_SOCKET", str(path))
    try:
        with pytest.raises(errors.Refused) as caught:
            client_request.request(SERVICE, "GET", "/x")
    finally:
        handle.stop()
    assert caught.value.code == code
    assert caught.value.exit_code == 11


@socket_transport_only
@pytest.mark.parametrize("code", ["not-loaded", "expired"])
def test_request_raises_no_usable_key(short_dir, monkeypatch, code):
    path = short_dir / "broker.sock"
    handle = Stub(path, GOLDEN["answers"][code].encode())
    monkeypatch.setenv("KEY_BROKER_SOCKET", str(path))
    try:
        with pytest.raises(errors.NoUsableKey) as caught:
            client_request.request(SERVICE, "GET", "/x")
    finally:
        handle.stop()
    assert caught.value.code == code
    assert caught.value.exit_code == 12


@socket_transport_only
@pytest.mark.parametrize(
    "answer",
    [b"this is not json\n", b'{"ok": false, "code": "nope"}\n'],
    ids=["not-json", "unknown-code"],
)
def test_request_raises_unreadable(short_dir, monkeypatch, answer):
    path = short_dir / "broker.sock"
    handle = Stub(path, answer)
    monkeypatch.setenv("KEY_BROKER_SOCKET", str(path))
    try:
        with pytest.raises(errors.Unreadable) as caught:
            client_request.request(SERVICE, "GET", "/x")
    finally:
        handle.stop()
    assert caught.value.code is None and caught.value.exit_code == 13


@socket_transport_only
def test_an_answer_ended_in_an_error_raises_answer_ended(short_dir, monkeypatch):
    path = short_dir / "broker.sock"
    handle = Stub(path, answer_bytes(chunks=[b"ab"], result="reflected"))
    monkeypatch.setenv("KEY_BROKER_SOCKET", str(path))
    try:
        answer = client_request.request(SERVICE, "POST", "/x")
        with pytest.raises(errors.AnswerEnded) as caught:
            list(answer.chunks)
    finally:
        handle.stop()
    assert caught.value.code == "reflected"
    assert caught.value.message == "key broker ended the answer (reflected)"
    assert caught.value.exit_code == 14


# ------------------------- d. the CLI exit codes ----------------------------


@pytest.mark.parametrize("kind", ERROR_KINDS)
def test_get_exits_with_the_error_code_and_prints_the_frozen_line_only(
    monkeypatch, capsys, kind
):
    exc, exit_code = error_case(kind)
    monkeypatch.setattr(client, "fetch", raiser(exc))
    assert client.main([SERVICE]) == exit_code
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == str(exc) + "\n"


@pytest.mark.parametrize("kind", ERROR_KINDS)
def test_the_get_verb_exits_with_the_error_code(monkeypatch, capsys, kind):
    exc, exit_code = error_case(kind)
    monkeypatch.setattr(client, "fetch", raiser(exc))
    assert cli.main(["get", SERVICE]) == exit_code
    assert capsys.readouterr().err == str(exc) + "\n"


@pytest.mark.parametrize("kind", ERROR_KINDS)
def test_request_exits_with_the_error_code_and_prints_the_frozen_line_only(
    monkeypatch, capsys, kind
):
    exc, exit_code = error_case(kind, verb="request")
    monkeypatch.setattr(client_request, "send", raiser(exc))
    fake_stdin(monkeypatch)
    assert client_request.main([SERVICE, "GET", "/x"]) == exit_code
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == str(exc) + "\n"


@pytest.mark.parametrize("kind", ERROR_KINDS)
def test_the_request_verb_exits_with_the_error_code(monkeypatch, capsys, kind):
    exc, exit_code = error_case(kind, verb="request")
    monkeypatch.setattr(client_request, "send", raiser(exc))
    fake_stdin(monkeypatch)
    assert cli.main(["request", SERVICE, "GET", "/x"]) == exit_code
    assert capsys.readouterr().err == str(exc) + "\n"


def test_get_usage_and_terminal_stay_two(monkeypatch, capsys):
    assert client.main([]) == 2
    assert capsys.readouterr().err == GOLDEN["client_lines"]["usage"] + "\n"
    out = Out(tty=True)
    monkeypatch.setattr(sys, "stdout", out)
    assert client.main([SERVICE]) == 2
    assert capsys.readouterr().err == GOLDEN["client_lines"]["terminal"] + "\n"


def test_request_usage_stays_two(monkeypatch, capsys):
    fake_stdin(monkeypatch)
    assert client_request.main([]) == 2
    assert capsys.readouterr().err == client_request.USAGE + "\n"


def test_the_windows_get_refusal_exits_fifteen(monkeypatch, capsys):
    monkeypatch.setattr("keysteward.config.PLATFORM", "win32")
    assert client.main([SERVICE]) == 15
    assert capsys.readouterr().err == client.PROXY_ONLY + "\n"


def test_the_windows_get_verb_exits_fifteen(monkeypatch, capsys):
    monkeypatch.setattr("keysteward.config.PLATFORM", "win32")
    assert cli.main(["get", SERVICE]) == 15
    assert capsys.readouterr().err == client.PROXY_ONLY + "\n"


def test_the_windows_request_refusal_exits_fifteen(monkeypatch, capsys):
    monkeypatch.setattr("keysteward.config.PLATFORM", "win32")
    assert client_request.main([SERVICE, "GET", "/x"]) == 15
    assert capsys.readouterr().err == client.REQUEST_REFUSED + "\n"


# -------------------------- e. the JSON error format ------------------------


def assert_json_line(err, kind, code, exit_code, message):
    lines = err.splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0]) == {
        "v": 1,
        "error": kind,
        "code": code,
        "exit": exit_code,
        "message": message,
    }


def run_get(monkeypatch, capsys, argv, exc=None, tty=False, env=None):
    if exc is not None:
        monkeypatch.setattr(client, "fetch", raiser(exc))
    if env is not None:
        monkeypatch.setenv("KEYSTEWARD_ERROR_FORMAT", env)
    out = Out(tty=tty)
    monkeypatch.setattr(sys, "stdout", out)
    code = client.main(list(argv))
    return code, capsys.readouterr().err, out.written


def run_request(monkeypatch, short_dir, argv, exc=None, env=None):
    if exc is not None:
        monkeypatch.setattr(client_request, "send", raiser(exc))
    if env is not None:
        monkeypatch.setenv("KEYSTEWARD_ERROR_FORMAT", env)
    return run(list(argv), monkeypatch, short_dir, stdin=b"x", stub=False)


@pytest.mark.parametrize(
    ("kind", "argv", "tty"),
    [
        ("usage", [], False),
        ("terminal", [SERVICE], True),
        ("failed", [SERVICE], False),
        ("not-running", [SERVICE], False),
        ("refused", [SERVICE], False),
        ("no-usable-key", [SERVICE], False),
        ("unreadable", [SERVICE], False),
        ("unavailable", [SERVICE], False),
    ],
)
def test_get_prints_one_json_line_for_each_failure_kind(
    monkeypatch, capsys, kind, argv, tty
):
    if kind in ("usage", "terminal"):
        exc, exit_code = None, 2
    else:
        exc, exit_code = error_case(kind)
    if kind == "terminal":
        message = GOLDEN["client_lines"]["terminal"]
    elif kind == "usage":
        message = GOLDEN["client_lines"]["usage"]
    else:
        message = str(exc)
    code_value = None if exc is None else exc.code
    variants = [
        (["--error-format", "json"] + argv, None),
        (["--error-format=json"] + argv, None),
        (argv, "json"),
    ]
    for args, env in variants:
        code, err, written = run_get(
            monkeypatch, capsys, args, exc=exc, tty=tty, env=env
        )
        assert code == exit_code and written == ""
        assert_json_line(err, kind, code_value, exit_code, message)


@pytest.mark.parametrize(
    ("kind", "argv"),
    [
        ("usage", []),
        ("failed", [SERVICE, "GET", "/x"]),
        ("not-running", [SERVICE, "GET", "/x"]),
        ("refused", [SERVICE, "GET", "/x"]),
        ("no-usable-key", [SERVICE, "GET", "/x"]),
        ("unreadable", [SERVICE, "GET", "/x"]),
        ("answer-ended", [SERVICE, "GET", "/x"]),
        ("unavailable", [SERVICE, "GET", "/x"]),
    ],
)
def test_request_prints_one_json_line_for_each_failure_kind(
    monkeypatch, short_dir, kind, argv
):
    if kind == "usage":
        exc, exit_code = None, 2
    else:
        exc, exit_code = error_case(kind, verb="request")
    message = client_request.USAGE if kind == "usage" else str(exc)
    code_value = None if exc is None else exc.code
    variants = [
        (["--error-format", "json"] + argv, None),
        (["--error-format=json"] + argv, None),
        (argv, "json"),
    ]
    for args, env in variants:
        got = run_request(monkeypatch, short_dir, args, exc=exc, env=env)
        assert got.code == exit_code and got.out == b""
        assert_json_line(got.err, kind, code_value, exit_code, message)


def test_the_text_format_beats_the_environment(monkeypatch, capsys, short_dir):
    exc, exit_code = error_case("refused")
    code, err, _ = run_get(
        monkeypatch,
        capsys,
        ["--error-format", "text", SERVICE],
        exc=exc,
        env="json",
    )
    assert code == exit_code
    assert err == str(exc) + "\n"
    got = run_request(
        monkeypatch,
        short_dir,
        ["--error-format", "text", SERVICE, "GET", "/x"],
        exc=exc,
        env="json",
    )
    assert got.code == exit_code and got.err == str(exc) + "\n"


def test_an_unknown_flag_value_is_a_text_usage_error(monkeypatch, capsys):
    assert client.main(["--error-format=yaml", SERVICE]) == 2
    assert capsys.readouterr().err == GOLDEN["client_lines"]["usage"] + "\n"
    fake_stdin(monkeypatch)
    assert client_request.main(["--error-format=yaml", SERVICE, "GET", "/x"]) == 2
    assert capsys.readouterr().err == client_request.USAGE + "\n"


def test_an_environment_value_other_than_json_gives_text(
    monkeypatch, capsys, short_dir
):
    exc, exit_code = error_case("refused")
    code, err, _ = run_get(monkeypatch, capsys, [SERVICE], exc=exc, env="yaml")
    assert code == exit_code and err == str(exc) + "\n"
    got = run_request(
        monkeypatch, short_dir, [SERVICE, "GET", "/x"], exc=exc, env="yaml"
    )
    assert got.code == exit_code and got.err == str(exc) + "\n"


def test_the_usage_line_text_is_unchanged(monkeypatch, capsys):
    assert client.main([]) == 2
    assert capsys.readouterr().err == GOLDEN["client_lines"]["usage"] + "\n"
    fake_stdin(monkeypatch)
    assert client_request.main([]) == 2
    assert capsys.readouterr().err == client_request.USAGE + "\n"


@socket_transport_only
def test_a_served_sentinel_never_reaches_stderr_in_text_or_json(
    short_dir, monkeypatch, capsys
):
    answer = f'{{"ok": false, "code": "nope", "value": "{SENTINEL}"}}\n'.encode()
    for n, argv in enumerate(([SERVICE], ["--error-format=json", SERVICE])):
        path = short_dir / f"c{n}.sock"
        serve_one(path, answer)
        monkeypatch.setenv("KEY_BROKER_SOCKET", str(path))
        code = client.main(argv)
        err = capsys.readouterr().err
        assert code == 13 and SENTINEL not in err


@socket_transport_only
def test_a_served_sentinel_never_reaches_the_request_stderr(monkeypatch, short_dir):
    answer = f'{{"ok": false, "code": "nope", "value": "{SENTINEL}"}}\n'.encode()
    for argv in (GOOD, ["--error-format=json"] + GOOD):
        got = run(list(argv), monkeypatch, short_dir, stdin=b"x", answer=answer)
        assert SENTINEL not in got.err and got.err.count("\n") == 1


def test_the_get_success_path_is_unchanged(monkeypatch, capsys):
    monkeypatch.setattr(client, "fetch", lambda service: "the-value")
    assert client.main([SERVICE]) == 0
    captured = capsys.readouterr()
    assert captured.out == "the-value" and captured.err == ""


@socket_transport_only
def test_the_request_success_path_is_unchanged(short_dir, monkeypatch):
    got = run(GOOD, monkeypatch, short_dir, stdin=b"x", answer=answer_bytes())
    assert got.code == 0 and got.out and got.err == ""


# --------------------------- f. the contract version -------------------------


def test_the_contract_version_flag_prints_one(monkeypatch, capsys):
    assert cli.main(["--contract-version"]) == 0
    assert capsys.readouterr().out == "1\n"


def test_the_contract_version_flag_takes_no_argument(capsys):
    assert cli.main(["--contract-version", "extra"]) == 2


# ------------------------------- g. the docs --------------------------------


def test_the_contract_document_names_the_version_codes_names_and_kinds():
    path = Path(__file__).resolve().parent.parent / "docs" / "contract.md"
    text = path.read_text()
    assert "Contract version: 1" in text
    for code in (10, 11, 12, 13, 14, 15):
        assert str(code) in text
    for module in (client, client_request, errors):
        for name in module.__all__:
            assert name in text
    for kind in (*ERROR_KINDS, "usage", "terminal"):
        assert kind in text


# ---------------------- h. the leading error format only ---------------------


def test_a_trailing_flag_is_a_plain_text_usage_error(monkeypatch, capsys):
    calls = []

    def fake_fetch(service):
        calls.append(service)
        return "the-value"

    monkeypatch.setattr(client, "fetch", fake_fetch)
    assert client.main([SERVICE, "--error-format", "json"]) == 2
    assert capsys.readouterr().err == GOLDEN["client_lines"]["usage"] + "\n"
    assert calls == []


def test_a_flag_in_a_positional_slot_is_a_plain_text_usage_error(monkeypatch, capsys):
    calls = []

    def fake_send(*args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(head={}, chunks=iter(()))

    monkeypatch.setattr(client_request, "send", fake_send)
    fake_stdin(monkeypatch)
    for argv in (
        [SERVICE, "GET", "--error-format=json"],
        [SERVICE, "GET", "/x", "--error-format=json"],
    ):
        assert client_request.main(argv) == 2
        assert capsys.readouterr().err == client_request.USAGE + "\n"
    assert calls == []
    assert client_request.main(["--error-format=json", "GET", "/x"]) == 2
    assert_json_line(capsys.readouterr().err, "usage", None, 2, client_request.USAGE)


def test_a_flag_shaped_header_value_is_left_alone(monkeypatch, capsys):
    calls = []

    def fake_send(service, method, path, headers=None, body=b""):
        calls.append((service, method, path, headers, body))
        return SimpleNamespace(head={}, chunks=iter(()))

    monkeypatch.setattr(client_request, "send", fake_send)
    fake_stdin(monkeypatch)
    argv = [SERVICE, "GET", "/x", "--header", "X-Note:--error-format"]
    assert client_request.main(argv) == 0
    assert calls == [(SERVICE, "GET", "/x", {"X-Note": "--error-format"}, b"")]


def test_the_last_leading_flag_wins(monkeypatch, capsys):
    exc, exit_code = error_case("refused")
    code, err, _ = run_get(
        monkeypatch,
        capsys,
        ["--error-format", "json", "--error-format", "text", SERVICE],
        exc=exc,
    )
    assert code == exit_code and err == str(exc) + "\n"
    code, err, _ = run_get(
        monkeypatch,
        capsys,
        ["--error-format=text", "--error-format=json", SERVICE],
        exc=exc,
    )
    assert code == exit_code
    assert_json_line(err, "refused", exc.code, exit_code, str(exc))


@socket_transport_only
def test_a_json_error_line_survives_quotes_and_a_backslash(short_dir, monkeypatch):
    reason = 'say "hi" \\ there'
    answer = (
        json.dumps({"ok": False, "code": "peer-refused", "reason": reason}) + "\n"
    ).encode()
    got = run(
        ["--error-format", "json"] + GOOD,
        monkeypatch,
        short_dir,
        stdin=b"x",
        answer=answer,
    )
    assert got.code == 11 and got.out == b""
    assert got.err.count("\n") == 1
    assert_json_line(
        got.err,
        "refused",
        "peer-refused",
        11,
        f"key broker refused the request (peer-refused): {reason}",
    )


@socket_transport_only
def test_a_busy_refusal_exits_eleven_in_text_and_json(short_dir, monkeypatch):
    answer = b'{"ok": false, "code": "busy"}\n'
    got = run(GOOD, monkeypatch, short_dir, stdin=b"x", answer=answer)
    assert got.code == 11 and got.out == b""
    assert got.err == "key broker refused the request (busy)\n"
    got = run(
        ["--error-format", "json"] + GOOD,
        monkeypatch,
        short_dir,
        stdin=b"x",
        answer=answer,
    )
    assert got.code == 11 and got.out == b""
    assert_json_line(
        got.err,
        "refused",
        "busy",
        11,
        "key broker refused the request (busy)",
    )
