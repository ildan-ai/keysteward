"""The verb is always argv[1], the five aliases match their verbs, and `service` is Windows only.

An alias and the verb it names run the same code, so on every path except `--help`
they print the same stdout and stderr and exit with the same code. An option in front
of the verb is a usage error and never runs the verb. On macOS and Linux nothing can
install a service.
"""

import json
import os
import re
import socket
import subprocess
import sys
import threading
import tomllib
from pathlib import Path

import pytest

from keysteward import cli
from keysteward import config as cfg
from test_broker import FIVE, REPO, SRC, write_config
from transport import socket_transport_only

GOLDEN = json.loads((Path(__file__).parent / "golden" / "contract.json").read_text())
SERVICE = "ALPHA_API_KEY"
WINDOWS_LINE = "keysteward: service is available on Windows only"
GET_USAGE = "usage: key-broker-get <SERVICE>"
REQUEST_USAGE = (
    "usage: key-broker-request <SERVICE> <METHOD> <PATH> [--header NAME:VALUE]...\n"
    "       key-broker-request --mode <SERVICE>"
)
VERBS = ("start", "stop", "status", "check", "get", "request", "launcher", "service")

with open(REPO / "pyproject.toml", "rb") as fh:
    SCRIPTS = tomllib.load(fh)["project"]["scripts"]

ALIAS_OF = {
    "get": "key-broker-get",
    "request": "key-broker-request",
    "start": "key-broker-start",
    "stop": "key-broker-stop",
    "status": "key-broker-status",
}


def alias_argv(verb: str, args):
    """The console script's entry, run the way its installed link runs it."""
    module, _, function = SCRIPTS[ALIAS_OF[verb]].partition(":")
    code = f"from {module} import {function}; {function}()"
    return [sys.executable, "-I", "-c", code, *args]


def verb_argv(verb: str, args):
    return [sys.executable, "-I", "-m", "keysteward", verb, *args]


def child_env(home: Path, extra=None, marked=False):
    """A clean environment that owns its own homes, so no real broker is reachable."""
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("KEY_BROKER", "KEYSTEWARD"))
    }
    for name in cfg.BUILTIN_AGENT_MARKERS:
        env.pop(name, None)
    if marked:
        env["CLAUDECODE"] = "1"
    env["HOME"] = str(home)
    env["XDG_CONFIG_HOME"] = str(home / "c")
    env["XDG_STATE_HOME"] = str(home / "s")
    env["XDG_DATA_HOME"] = str(home / "d")
    env["XDG_RUNTIME_DIR"] = str(home / "r")
    env.update(extra or {})
    return env


def run(argv, env, stdin=subprocess.DEVNULL):
    done = subprocess.run(
        argv, env=env, stdin=stdin, capture_output=True, timeout=60, check=False
    )
    return done.returncode, done.stdout, done.stderr


USAGE_NAMES = (
    (b"usage: keysteward get ", b"usage: key-broker-get "),
    (b"usage: keysteward request ", b"usage: key-broker-request "),
    (b"       keysteward request --mode", b"       key-broker-request --mode"),
)


def same_program_name(result):
    """The verb's stderr with the program name in its usage lines set to the alias's."""
    code, out, err = result
    for old, new in USAGE_NAMES:
        err = err.replace(old, new)
    return code, out, err


def both(verb, args, home, extra=None, marked=False):
    env = child_env(home, extra, marked)
    return (
        run(alias_argv(verb, args), env),
        run(verb_argv(verb, args), env),
    )


# (verb, arguments, environment additions, marked, exit codes that are right)
NO_SOCKET = {"KEYSTEWARD_SOCKET": "SOCK"}
CASES = [
    ("get", [], {}, False, {2}),
    ("get", [SERVICE, "extra"], {}, False, {2}),
    ("get", ["--error-format", "json"], {}, False, {2}),
    ("get", ["--error-format=yaml", SERVICE], {}, False, {2}),
    ("get", [SERVICE, "--error-format", "json"], {}, False, {2}),
    ("get", [], {"KEYSTEWARD_ERROR_FORMAT": "json"}, False, {2}),
    ("get", [SERVICE], NO_SOCKET, False, {10}),
    ("get", ["--error-format", "json", SERVICE], NO_SOCKET, False, {10}),
    ("get", ["--error-format", "text", SERVICE], NO_SOCKET, False, {10}),
    ("get", [SERVICE], {"KEYSTEWARD_ERROR_FORMAT": "json", **NO_SOCKET}, False, {10}),
    ("request", [], {}, False, {2}),
    ("request", [SERVICE, "GET"], {}, False, {2}),
    ("request", ["--bad", SERVICE, "GET", "/x"], {}, False, {2}),
    ("request", [SERVICE, "GET", "/x", "--header"], {}, False, {2}),
    ("request", ["--mode"], {}, False, {2}),
    ("request", ["--mode", SERVICE, "extra"], {}, False, {2}),
    ("request", ["--mode", SERVICE], {}, False, {1}),
    ("request", ["--error-format", "json", "--mode", SERVICE], {}, False, {1}),
    ("request", [SERVICE, "GET", "/x"], NO_SOCKET, False, {10}),
    (
        "request",
        ["--error-format", "json", SERVICE, "GET", "/x"],
        NO_SOCKET,
        False,
        {10},
    ),
    ("request", ["--error-format=yaml", SERVICE, "GET", "/x"], NO_SOCKET, False, {2}),
    ("status", [], {}, False, {1, 2}),
    ("status", ["extra"], {}, False, {2}),
    ("start", [], {}, True, {1}),
    ("start", ["extra"], {}, True, {2}),
    ("start", ["--opt"], {}, True, {2}),
    ("stop", [], {}, True, {1}),
    ("stop", ["extra"], {}, True, {2}),
    ("stop", ["--opt"], {}, True, {2}),
]


@pytest.mark.parametrize("verb,args,extra,marked,codes", CASES)
def test_an_alias_and_its_verb_match_on_every_stream_and_the_exit_code(
    short_dir, verb, args, extra, marked, codes
):
    extra = {
        k: str(short_dir / "none.sock") if v == "SOCK" else v for k, v in extra.items()
    }
    alias, plain = both(verb, args, short_dir, extra, marked)
    assert alias[0] in codes, alias
    assert alias == same_program_name(plain)
    # A table of crashes would match too: the refusal is the one the cases name.
    assert b"Traceback" not in alias[2]


def test_the_table_names_every_alias_and_every_verb_it_runs():
    assert sorted({case[0] for case in CASES}) == sorted(ALIAS_OF)
    assert set(ALIAS_OF.values()) <= set(SCRIPTS)
    for alias, target in ((a, SCRIPTS[a]) for a in ALIAS_OF.values()):
        assert re.fullmatch(r"keysteward\.\w+:\w+", target), alias


def test_the_only_difference_is_the_program_name_in_a_usage_line(short_dir):
    # The verb's usage lines name the verb, as they did in the first release; the
    # alias lines are frozen. Nothing else about the two forms differs.
    alias, plain = both("get", [], short_dir)
    assert alias[2] == (GET_USAGE + "\n").encode()
    assert plain[2] == b"usage: keysteward get <SERVICE>\n"
    alias, plain = both("request", [], short_dir)
    assert alias[2] == (REQUEST_USAGE + "\n").encode()
    assert plain[2] == (
        b"usage: keysteward request <SERVICE> <METHOD> <PATH> [--header NAME:VALUE]...\n"
        b"       keysteward request --mode <SERVICE>\n"
    )
    assert alias[2] != plain[2] and alias[2] == same_program_name(plain)[2]
    # The helper changes nothing outside a usage line.
    other = (2, b"keysteward get\n", b"key broker refused the request (busy)\n")
    assert same_program_name(other) == other


def test_a_mode_query_with_a_config_matches(short_dir):
    folder = short_dir / "cfg"
    folder.mkdir(mode=0o700)
    path = write_config(folder)
    alias, plain = both(
        "request", ["--mode", FIVE[0]], short_dir, {"KEYSTEWARD_CONFIG": str(path)}
    )
    assert alias[0] == 0 and alias[1] == b"get\n"
    assert alias == same_program_name(plain)


def serve_many(path: Path, answer: bytes, count: int) -> threading.Thread:
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    listener.listen(count)

    def run_server() -> None:
        for _ in range(count):
            conn, _ = listener.accept()
            conn.recv(4096)
            conn.sendall(answer)
            conn.close()
        listener.close()

    thread = threading.Thread(target=run_server, daemon=True)
    thread.start()
    return thread


@socket_transport_only
@pytest.mark.parametrize(
    "answer,code",
    [
        (GOLDEN["answers"]["ok"].encode(), 0),
        (GOLDEN["answers"]["unknown-service"].encode(), 11),
        (GOLDEN["answers"]["not-loaded"].encode(), 12),
        (b"not json\n", 13),
    ],
)
@pytest.mark.parametrize("flags", [[], ["--error-format", "json"]])
def test_get_matches_its_alias_against_a_stand_in_daemon(
    short_dir, answer, code, flags
):
    sock = short_dir / "s.sock"
    serve_many(sock, answer, 2)
    alias, plain = both(
        "get", [*flags, SERVICE], short_dir, {"KEYSTEWARD_SOCKET": str(sock)}
    )
    assert alias[0] == code
    assert alias == same_program_name(plain)
    if code == 0:
        assert alias[1] != b""
    else:
        assert alias[1] == b"" and alias[2] != b""


# ---- the verb is argv[1] ----

LEADING = (
    ["--opt"],
    ["-x"],
    ["--"],
    ["-"],
    ["--help"],
    ["-h"],
    ["--contract-version"],
    ["--error-format", "json"],
    ["--error-format=json"],
    ["--opt", "value"],
)


@pytest.fixture
def tripwires(monkeypatch):
    """Every handler a verb reaches fails the test when it is called."""
    from keysteward import client, client_request, launcher_cmd

    called = []

    def trip(name):
        def fn(*args, **kwargs):
            called.append(name)
            raise AssertionError(f"{name} ran")

        return fn

    for name in ("start", "stop", "status", "check"):
        monkeypatch.setattr(cli, name, trip(name))
    monkeypatch.setattr(client, "main", trip("get"))
    monkeypatch.setattr(client_request, "main", trip("request"))
    monkeypatch.setattr(launcher_cmd, "run", trip("launcher"))
    return called


@pytest.mark.parametrize("platform", ["darwin", "linux", "win32"])
@pytest.mark.parametrize("lead", LEADING, ids=lambda lead: " ".join(lead))
@pytest.mark.parametrize("verb", VERBS)
def test_a_dash_led_word_before_the_verb_never_runs_the_verb(
    tripwires, monkeypatch, capsys, platform, lead, verb
):
    if lead in (["--help"], ["-h"], ["--contract-version"]):
        argv = [*lead, verb]
    else:
        argv = [*lead, verb, "x"]
    monkeypatch.setattr(cfg, "PLATFORM", platform)
    assert cli.main(argv) == 2
    out, err = capsys.readouterr()
    assert out == "" and err.startswith("usage: keysteward ")
    assert tripwires == []


def test_the_tripwire_catches_a_verb_that_runs(tripwires, monkeypatch):
    # The same table must be able to fail: a handler that is reached raises.
    monkeypatch.setattr(cfg, "PLATFORM", "linux")
    with pytest.raises(AssertionError, match="status ran"):
        cli.main(["status"])
    assert tripwires == ["status"]


@pytest.mark.parametrize("lead", LEADING[:4], ids=lambda lead: " ".join(lead))
@pytest.mark.parametrize("verb", ["status", "get", "request", "service"])
def test_a_process_with_a_dash_led_word_before_the_verb_exits_two(
    short_dir, lead, verb
):
    code, out, err = run(
        [sys.executable, "-I", "-m", "keysteward", *lead, verb, "x"],
        child_env(short_dir),
    )
    assert code == 2 and out == b""
    assert err.decode().startswith("usage: keysteward ")


@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_help_and_the_contract_version_still_work(short_dir, flag):
    code, out, err = run(verb_argv(flag, []), child_env(short_dir))
    assert code == 0 and err == b""
    assert out.decode().startswith("usage: keysteward ")
    code, out, err = run(verb_argv("--contract-version", []), child_env(short_dir))
    assert (code, out, err) == (0, b"1\n", b"")


def test_the_alias_help_lines_are_unchanged(short_dir):
    for verb, text in (("get", GET_USAGE), ("request", REQUEST_USAGE)):
        code, out, err = run(alias_argv(verb, ["--help"]), child_env(short_dir))
        assert (code, out.decode().rstrip("\n"), err) == (0, text, b"")
    for verb in ("start", "stop", "status"):
        code, out, err = run(alias_argv(verb, ["--help"]), child_env(short_dir))
        assert (code, out, err) == (0, f"usage: key-broker-{verb}\n".encode(), b"")


# ---- service ----


@pytest.mark.parametrize("platform", ["darwin", "linux"])
@pytest.mark.parametrize(
    "args", [["install"], ["uninstall"], [], ["install", "extra"], ["pin-read", "f"]]
)
def test_service_is_windows_only_on_macos_and_linux(
    monkeypatch, capsys, platform, args
):
    monkeypatch.setattr(cfg, "PLATFORM", platform)
    assert cli.main(["service", *args]) == 2
    out, err = capsys.readouterr()
    assert out == "" and err == WINDOWS_LINE + "\n"


@pytest.mark.parametrize("verb", ["install", "uninstall"])
def test_a_service_command_creates_nothing_and_runs_nothing(short_dir, verb):
    probe = (
        "import subprocess, os, sys\n"
        "def boom(*a, **k):\n"
        "    raise AssertionError('a process was started')\n"
        "subprocess.run = subprocess.Popen = os.system = os.execv = boom\n"
        "import keysteward.cli as c\n"
        f"rc = c.main(['service', '{verb}'])\n"
        "bad = [m for m in sys.modules if m.endswith(('service_windows', 'cli_windows'))]\n"
        "print(rc, bad)\n"
    )
    home = short_dir / "home"
    home.mkdir()
    env = child_env(home)
    done = subprocess.run(
        [sys.executable, "-I", "-c", probe], env=env, capture_output=True, check=False
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout == b"2 []\n"
    assert done.stderr == (WINDOWS_LINE + "\n").encode()
    assert list(home.rglob("*")) == []


def test_the_module_entry_refuses_service_install_with_exit_two(short_dir):
    code, out, err = run(verb_argv("service", ["install"]), child_env(short_dir))
    assert (code, out, err) == (2, b"", (WINDOWS_LINE + "\n").encode())


@pytest.mark.parametrize("name", ["install", "uninstall", "pin-read"])
def test_windows_still_routes_service_to_its_own_handler(monkeypatch, capsys, name):
    from keysteward import cli_windows

    seen = []
    monkeypatch.setattr(cfg, "PLATFORM", "win32")
    monkeypatch.setattr(
        cli_windows, "_service", lambda args, win: seen.append(list(args)) or 0
    )
    assert cli.main(["service", name]) == 0
    assert seen == [[name]]
    assert WINDOWS_LINE not in capsys.readouterr().err


SERVICE_INSTALL_CODE = re.compile(
    r"systemctl|systemd|LaunchAgents|LaunchDaemons|\.plist\b|crontab|"
    r"launchctl[\"',\s]+(?!managername)\w+"
)


def service_hits(text: str):
    return SERVICE_INSTALL_CODE.findall(text)


def test_no_module_for_macos_or_linux_can_install_a_service():
    scanned = [
        p
        for p in SRC.rglob("*.py")
        if "windows" not in p.name and "winapi" not in p.name
    ]
    assert len(scanned) > 20
    hits = {p.name: service_hits(p.read_text()) for p in scanned}
    assert {name: found for name, found in hits.items() if found} == {}
    # The query the client makes is read only, and the scan must be able to see it.
    assert any("launchctl" in p.read_text() for p in scanned)


@pytest.mark.parametrize(
    "text",
    [
        'subprocess.run(["systemctl", "enable", "x"])',
        "path = Path.home() / 'Library/LaunchAgents/x.plist'",
        'run(["launchctl", "bootstrap", domain, plist])',
        'run(["launchctl", "load", plist])',
    ],
)
def test_the_service_scan_flags_an_installer(text):
    assert service_hits(text)


def test_the_service_scan_allows_the_read_only_session_query():
    assert service_hits('["launchctl", "managername"]') == []


def test_no_console_script_installs_a_service():
    assert not [name for name in SCRIPTS if "service" in name]


def test_the_contract_document_says_where_the_verb_goes_and_what_service_does():
    text = (REPO / "docs" / "contract.md").read_text()
    assert f"`{WINDOWS_LINE}`" in text
    assert "A command line that puts an option before the verb is a usage error" in text
    for name in ALIAS_OF.values():
        assert f"`{name}`" in text
