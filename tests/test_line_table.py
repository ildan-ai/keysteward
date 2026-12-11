"""Every line the tool prints, old to new: the new text is there byte for byte and
the old one is gone, in plain text and in the JSON `message`.

The table is the one the 3.0.0 record fixes. A line that a test can make the code
print is produced by running the code; a line that only a live daemon prints (the
start and stop progress lines) is checked as a literal in the source file that
prints it. The comparison has controls: one altered byte fails it, and an old name
fails the absence check.
"""

import json
import re
from pathlib import Path
from typing import Callable, Dict, List, Tuple

import pytest

from keysteward import cli, client, client_request, errors
from keysteward import config as cfg
from test_broker import REPO

KEY = "key"
BROKER = "broker"
OLD = re.compile(KEY + "[-_ ]" + BROKER, re.IGNORECASE)
SRC = REPO / "src" / "keysteward"

HINT = "keysteward is not running; start it in a terminal with keysteward start"
GET_USAGE = "usage: keysteward get <SERVICE>"
REQUEST_USAGE = (
    "usage: keysteward request <SERVICE> <METHOD> <PATH> [--header NAME:VALUE]...\n"
    "       keysteward request --mode <SERVICE>"
)


def same(actual: str, expected: str) -> bool:
    """The comparison under test: equal byte for byte, and no old name in it."""
    return actual == expected and not OLD.search(actual)


def altered(text: str) -> str:
    """The same text with its last byte changed by one bit."""
    return text[:-1] + chr(ord(text[-1]) ^ 1)


# ------------------------- lines the code is made to print ------------------


def error_message(make: Callable[[], Exception]) -> str:
    return str(make())


RUN: Dict[str, Tuple[Callable[[], str], str]] = {
    "start hint (client)": (lambda: client.START_HINT, HINT),
    "start hint (cli)": (lambda: cli.HINT, HINT),
    "no usable key, not-loaded (client)": (
        lambda: client._error_for_code("not-loaded").message,
        f"keysteward holds no usable key (not-loaded); {HINT}",
    ),
    "no usable key, expired (client)": (
        lambda: client._error_for_code("expired").message,
        f"keysteward holds no usable key (expired); {HINT}",
    ),
    "no usable key, not-loaded (request)": (
        lambda: client_request._refusal({"code": "not-loaded"}).message,
        f"keysteward holds no usable key (not-loaded); {HINT}",
    ),
    "unreadable (client)": (
        lambda: client._error_for_code("nonsense").message,
        "keysteward sent an unreadable answer",
    ),
    "unreadable (request)": (
        lambda: client_request._refusal({"code": "nonsense"}).message,
        "keysteward sent an unreadable answer",
    ),
    "start refusal": (
        lambda: cli.START_REFUSAL,
        "refusing: starting keysteward is the operator's act; "
        "run it in a plain terminal",
    ),
    "usage of get": (lambda: client_usage("get"), GET_USAGE),
    "usage of request": (lambda: client_usage("request"), REQUEST_USAGE),
}
for _code in ("unknown-service", "peer-refused", "rate-limited", "malformed"):
    RUN[f"refused, {_code} (client)"] = (
        lambda code=_code: client._error_for_code(code).message,
        f"keysteward refused the request ({_code})",
    )
for _code in ("busy", "limit"):
    RUN[f"refused, {_code} (request)"] = (
        lambda code=_code: client_request._refusal({"code": code}).message,
        f"keysteward refused the request ({_code})",
    )


def client_usage(which: str) -> str:
    import contextlib
    import io

    buffer = io.StringIO()
    with contextlib.redirect_stderr(buffer):
        if which == "get":
            assert client.main([]) == 2
        else:
            assert client_request.main([]) == 2
    return buffer.getvalue().rstrip("\n")


@pytest.mark.parametrize("label", sorted(RUN))
def test_each_line_the_code_prints_is_the_new_text_and_not_the_old(label):
    make, expected = RUN[label]
    assert same(make(), expected), label


@pytest.mark.parametrize("label", sorted(RUN))
def test_each_line_is_the_new_text_in_the_json_message_too(label, capsys):
    make, expected = RUN[label]
    errors.say_failure("failed", 1, make(), None, use_json=True)
    shape = json.loads(capsys.readouterr().err)
    assert set(shape) == {"v", "error", "code", "exit", "message"}
    assert shape["v"] == 1
    assert same(shape["message"], expected), label


# ------------------------- lines that need a state to print -----------------


def test_the_config_unusable_line(monkeypatch):
    def refuse(path):
        raise errors.BrokerError("the config is open to others")

    monkeypatch.delenv("KEYSTEWARD_SOCKET", raising=False)
    monkeypatch.setattr(cfg, "PLATFORM", "linux")
    monkeypatch.setattr(cfg, "read_trusted_config", refuse)
    with pytest.raises(RuntimeError) as caught:
        client.socket_path()
    assert same(
        str(caught.value),
        "keysteward config unusable: the config is open to others",
    )


def test_the_request_mode_lines(monkeypatch):
    class Loaded:
        proxies = {"A": object()}
        get_services = ("B",)

    monkeypatch.setattr(cfg, "load_config", lambda path: Loaded())
    with pytest.raises(RuntimeError) as caught:
        client_request.mode("C")
    assert same(
        str(caught.value),
        "keysteward: C is in neither proxy nor get_services of the config",
    )

    def refuse(path):
        raise errors.BrokerError("no good")

    monkeypatch.setattr(cfg, "load_config", refuse)
    with pytest.raises(RuntimeError) as caught:
        client_request.mode("A")
    assert same(str(caught.value), "keysteward: no good")


def test_the_python_too_old_line(capsys):
    assert cli.start(version_info=(3, 10)) == 1
    assert same(
        capsys.readouterr().err,
        "keysteward needs Python 3.11 or later; python3 is 3.10\n",
    )


@pytest.mark.parametrize("verb", ["start", "stop"])
def test_the_agent_session_refusals(verb, monkeypatch, capsys, xdg):
    monkeypatch.setenv("CLAUDECODE", "1")
    assert getattr(cli, verb)() == 1
    expected = {
        "start": "refusing: starting keysteward is the operator's act; "
        "run it in a plain terminal",
        "stop": "refusing: stopping keysteward cuts key access for every tool; "
        "the operator runs it",
    }[verb]
    assert same(capsys.readouterr().err.rstrip("\n"), expected)


def test_the_nothing_to_stop_line(monkeypatch, capsys, xdg):
    assert cli.stop() == 0
    assert same(capsys.readouterr().out.rstrip("\n"), "keysteward is not running")


# ----------------- lines only a live daemon prints: the source literal ------

LITERALS: List[Tuple[str, str]] = [
    ("cli.py", '"another keysteward start is running"'),
    ("cli.py", 'f"keysteward is already running (pid {running}); "'),
    ("cli.py", '"stop it with keysteward stop"'),
    ("cli.py", '"keysteward could not record its program path; stopped it"'),
    ("cli.py", '"keysteward exited before it was ready; last log lines:"'),
    (
        "cli.py",
        '"keysteward starting in the background; approve the 1Password prompt. "',
    ),
    ("cli.py", '"keysteward exited; last log lines:"'),
    (
        "cli.py",
        'f"keysteward is serving (pid {child.pid}); you can close this terminal"',
    ),
    ("cli.py", 'f"pid {pid} is not a running keysteward; nothing was signalled"'),
    ("cli.py", 'f"stopping keysteward pid {pid}"'),
    (
        "cli.py",
        '"keysteward: no config at {path}; a config left under the previous product "',
    ),
    ("server.py", '"another keysteward holds this socket"'),
    ("server.py", '"another keysteward is already serving the socket"'),
    ("server.py", 'f"keysteward: internal error in a request ({type(exc).__name__})"'),
    ("daemon.py", 'f"keysteward: {line}"'),
    ("rotating_log.py", 'f"keysteward: log rotation failed ({problem}); "'),
    ("rotating_log.py", 'f"keysteward: log rotated; earlier lines are in {name}"'),
    ("service_windows.py", '"keysteward: listening on'),
    ("service_windows.py", 'audit("keysteward: stopped")'),
    ("client_request.py", 'f"keysteward ended the answer ({exc.code})"'),
    (
        "cli_windows.py",
        "f\"keysteward is {answer.get('state')}; you can close this terminal\"",
    ),
]


@pytest.mark.parametrize(("name", "fragment"), LITERALS)
def test_a_line_only_a_daemon_prints_is_in_the_source_as_the_new_text(name, fragment):
    body = (SRC / name).read_text()
    assert fragment in body, f"{name}: {fragment}"
    assert not OLD.search(fragment)


# ---------------------------------- controls --------------------------------


def test_the_comparison_fails_when_one_byte_is_altered():
    for label in RUN:
        make, expected = RUN[label]
        assert same(make(), expected)
        assert not same(make(), altered(expected)), label
        assert not same(altered(make()), expected), label


def test_the_comparison_fails_on_an_old_name_even_when_the_text_matches():
    old_line = KEY + " " + BROKER + " is not running"
    assert not same(old_line, old_line)
    assert not same(KEY + "-" + BROKER + ": x", KEY + "-" + BROKER + ": x")


def test_the_literal_check_fails_on_a_fragment_that_is_not_there():
    body = Path(SRC / "cli.py").read_text()
    assert altered('"another keysteward start is running"') not in body
