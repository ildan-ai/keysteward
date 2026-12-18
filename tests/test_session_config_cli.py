"""Session grants: the config keys, the cut file, the cut verb, the status lines,
the platform log and the daemon's log path."""

import json
import os
import sys
import threading
import time

import pytest

from grant_support import OWN
from keysteward import config as cfg
from keysteward import cuts as cutfile
from keysteward import daemon, platlog, session_cli
from keysteward.errors import BrokerError
from test_hand_out_mode import mixed_config
from test_operator_check import homes, run_verb  # noqa: F401

HOME_TOML_TAIL = ""


# --------------------------------------- config ---------------------------------------


def load(short_dir, programs=None, **top):
    path = mixed_config(short_dir, programs or {"prog": ["H1"]}, **top)
    return cfg.load_config(str(path))


def test_the_keys_default_to_absent_which_means_no_cap(short_dir):
    loaded = load(short_dir)
    assert (loaded.session_max_per_hour, loaded.no_session_max_per_hour) == (None, None)
    assert loaded.program_budgets == {}


def test_the_keys_are_read_when_set(short_dir):
    loaded = load(short_dir, session_max_per_hour=400, no_session_max_per_hour=200)
    assert (loaded.session_max_per_hour, loaded.no_session_max_per_hour) == (400, 200)


@pytest.mark.parametrize("key", ["session_max_per_hour", "no_session_max_per_hour"])
@pytest.mark.parametrize("value", [0, 1201, -5, True, 1.5, "400"])
def test_each_cap_key_is_refused_outside_its_bounds_and_never_clamped(
    short_dir, key, value
):
    with pytest.raises(BrokerError) as info:
        load(short_dir, **{key: value})
    assert str(info.value) == f"{key} must be a whole number from 1 to 1200"


@pytest.mark.parametrize("value", [1, 1200])
def test_the_bounds_themselves_are_accepted(short_dir, value):
    assert load(short_dir, session_max_per_hour=value).session_max_per_hour == value


def test_a_repeated_key_is_refused_by_the_parser(short_dir):
    path = mixed_config(short_dir, {"prog": ["H1"]})
    path.write_text(path.read_text() + "session_max_per_hour = 1\n")
    text = "session_max_per_hour = 1\n" + path.read_text()
    path.write_text(text)
    with pytest.raises(BrokerError):
        cfg.load_config(str(path))


def test_a_term_key_does_not_exist_and_is_refused_by_name(short_dir):
    with pytest.raises(BrokerError, match="unknown config field session_grant_hours"):
        load(short_dir, session_grant_hours=8)


def test_a_program_entry_may_carry_its_own_budget(short_dir):
    path = mixed_config(short_dir, {"feed": ["H1"]})
    path.write_text(
        path.read_text().replace(
            'services = ["H1"]', 'services = ["H1"]\nmax_per_hour = 100'
        )
    )
    loaded = cfg.load_config(str(path))
    assert loaded.program_budgets == {"feed": 100}


@pytest.mark.parametrize("value", ["0", "1201", "true", "1.5", '"9"'])
def test_a_program_budget_outside_its_bounds_is_refused(short_dir, value):
    path = mixed_config(short_dir, {"feed": ["H1"]})
    path.write_text(
        path.read_text().replace(
            'services = ["H1"]', f'services = ["H1"]\nmax_per_hour = {value}'
        )
    )
    with pytest.raises(BrokerError, match="max_per_hour must be a whole number"):
        cfg.load_config(str(path))


def test_a_program_budget_on_an_agent_program_is_refused(short_dir):
    folder = short_dir / "claude"
    folder.mkdir()
    tool = folder / "agentish"
    tool.write_text("#!/usr/bin/env python3\n")
    tool.chmod(0o755)
    path = mixed_config(short_dir, {"feed": ["H1"]})
    path.write_text(
        path.read_text()
        + f'[sanctioned.agentish]\npath = "{tool}"\nservices = ["H2"]\nmax_per_hour = 5\n'
    )
    with pytest.raises(BrokerError) as info:
        cfg.load_config(str(path))
    assert str(info.value) == (
        "sanctioned.agentish is an agent program; max_per_hour is for other programs"
    )


def test_windows_refuses_the_keys_and_the_program_field_by_name():
    for key in ("session_max_per_hour", "no_session_max_per_hour"):
        assert key in cfg.UNIX_ONLY_KEYS
        assert key in cfg.WINDOWS_KEY_REFUSALS
        assert "not accepted on Windows" in cfg.WINDOWS_KEY_REFUSALS[key]


# ------------------------------------- the cut file -------------------------------------


@pytest.mark.parametrize(
    "line, parts",
    [("s1 123 456", 1), ("s12 7 1 2", 2), ("detached", 1), ("overflow", 2)],
)
def test_a_line_in_the_grammar_round_trips(line, parts):
    cut = cutfile.parse_line(line, parts)
    assert cutfile.format_line(cut, parts) == line


@pytest.mark.parametrize(
    "line, parts",
    [
        ("none", 1),
        ("p1", 1),
        ("s1 123", 1),
        ("s1 123 4 5", 1),
        ("s1 123 4", 2),
        ("s1 -1 4", 1),
        ("s1 12 x", 1),
        ("s 12 4", 1),
        ("s1234567 12 4", 1),
        ("S1 12 4", 1),
        ("s1  12 4", 1),
        ("", 1),
    ],
)
def test_a_line_outside_the_grammar_is_refused(line, parts):
    with pytest.raises(cutfile.CutFileError):
        cutfile.parse_line(line, parts)


def test_a_file_without_a_final_line_feed_is_refused():
    with pytest.raises(cutfile.CutFileError):
        cutfile.parse("detached", 1)


def test_the_verb_appends_no_entry_twice_and_the_label_is_only_a_hint(short_dir):
    path = str(short_dir / "cuts")
    assert cutfile.append(path, OWN, cutfile.Cut("s1", 5, (9, 0)), 1) is True
    assert cutfile.append(path, OWN, cutfile.Cut("s4", 5, (9, 0)), 1) is False
    assert cutfile.append(path, OWN, cutfile.Cut("detached"), 1) is True
    assert cutfile.append(path, OWN, cutfile.Cut("detached"), 1) is False
    assert open(path).read() == "s1 5 9\ndetached\n"
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"


def test_the_verb_refuses_once_the_file_is_over_its_bound(short_dir):
    path = str(short_dir / "cuts")
    with open(path, "w") as handle:
        handle.write("detached\n" * 400)
    os.chmod(path, 0o600)
    with pytest.raises(cutfile.CutFileError, match="over its size bound"):
        cutfile.append(path, OWN, cutfile.Cut("overflow"), 1)


def test_a_link_another_owner_and_a_wide_mode_are_refused(short_dir):
    link = str(short_dir / "cuts")
    os.symlink("/nonexistent", link)
    with pytest.raises(cutfile.CutFileError):
        cutfile.read(link, OWN, 1)
    os.unlink(link)
    with open(link, "w") as handle:
        handle.write("detached\n")
    os.chmod(link, 0o640)
    with pytest.raises(cutfile.CutFileError, match="mode 0600"):
        cutfile.read(link, OWN, 1)
    os.chmod(link, 0o600)
    with pytest.raises(cutfile.CutFileError, match="another user"):
        cutfile.read(link, OWN + 1, 1)
    assert cutfile.read(str(short_dir / "absent"), OWN, 1) is None


def test_a_rewrite_holds_exactly_the_entries_at_mode_0600(short_dir):
    path = str(short_dir / "cuts")
    cutfile.rewrite(path, [cutfile.Cut("s2", 8, (3, 0))], 1)
    assert open(path).read() == "s2 8 3\n"
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"


# ---------------------------------- the verb and status ----------------------------------


def entry(label, **changes):
    item = {
        "label": label,
        "kind": "claude" if label.startswith("s") else "-",
        "root": 4321 if label.startswith("s") else None,
        "started": [11, 12] if label.startswith("s") else None,
        "made": 1.0,
        "used": 3,
        "cap": 400,
        "services": ["alpha"],
        "cut": False,
    }
    item.update(changes)
    return item


def test_status_prints_one_line_per_session_and_the_platform_log():
    data = {
        "sessions": [
            entry("s1"),
            entry("none", cap=None, services=[]),
            entry("p1", program="feed", cap=100),
            entry("detached", cut=True),
        ],
        "platform_log": "none",
    }
    lines = session_cli.session_lines(data)
    assert lines[0] == "session s1: claude, root 4321, 3 of 400 an hour, services alpha"
    assert lines[1] == "session none: -, no root, 3 an hour (no cap), services none"
    assert lines[2].startswith("session p1 (feed): ")
    assert lines[3].endswith(", CUT")
    assert lines[4] == "platform log: none"


def test_status_without_the_new_fields_prints_nothing_more():
    assert session_cli.session_lines({}) == []


@pytest.mark.parametrize(
    "bad",
    [
        {"sessions": "x"},
        {"sessions": [{"label": "../etc"}]},
        {"sessions": [entry("s1", used=True)]},
        {"sessions": [entry("s1", cap=0)]},
        {"sessions": [entry("s1", cut="yes")]},
        {"sessions": [entry("s1", root=None)]},
        {"sessions": [entry("s1"), entry("s1")]},
        {"sessions": [entry("s1", services=["a b"])]},
        {"platform_log": "maybe"},
    ],
)
def test_a_status_file_with_a_bad_session_field_is_refused(bad):
    with pytest.raises(ValueError):
        session_cli.session_lines(bad)


@pytest.fixture
def verb(homes, monkeypatch, capsys):  # noqa: F811
    """`cut-session` with the session checks passed and a status file the test writes."""
    from keysteward import cli, session

    _, _, state_home = homes
    folder = state_home / "keysteward"
    folder.mkdir(parents=True)
    monkeypatch.setattr(session, "verify_start", lambda extra=(): None)
    monkeypatch.setattr(session_cli, "CONFIRM_SECONDS", 0.6)
    monkeypatch.setattr(cutfile, "start_parts", lambda: 2)

    class Verb:
        status = folder / "status"
        cuts = folder / "cuts"

        def write_status(self, sessions, beat=None):
            self.status.write_text(
                json.dumps(
                    {
                        "beat": time.time() if beat is None else beat,
                        "cap_at": time.time() + 99,
                        "services": ["a"],
                        "sessions": sessions,
                    }
                )
            )

        def run(self, *args):
            code = cli.main(["cut-session", *args])
            out = capsys.readouterr()
            return code, out.out, out.err

    return Verb()


def test_the_verb_appends_the_identity_and_confirms_when_the_daemon_shows_the_cut(verb):
    verb.write_status([entry("s1")])

    def daemon_side():
        for _ in range(100):
            if verb.cuts.exists():
                verb.write_status([entry("s1", cut=True)])
                return
            time.sleep(0.02)

    threading.Thread(target=daemon_side, daemon=True).start()
    code, out, err = verb.run("s1")
    assert (code, err) == (0, "")
    assert "cut applied: s1" in out
    assert verb.cuts.read_text() == "s1 4321 11 12\n"


def test_a_stale_status_file_or_another_root_is_not_a_confirmation(verb):
    # An earlier run left the label cut for another process, long before the verb ran.
    verb.write_status([entry("s1", cut=True, root=999)])
    old = time.time() - 3600
    os.utime(verb.status, (old, old))
    verb.write_status([entry("s1")])
    code, out, err = verb.run("s1")
    assert code == 1 and "the cut is written but not confirmed" in err
    assert "cut applied" not in out
    # A fresh status that shows the label cut for a different root is no proof either.
    verb.cuts.unlink()

    def other_root():
        for _ in range(100):
            if verb.cuts.exists():
                verb.write_status([entry("s1", cut=True, root=999)])
                return
            time.sleep(0.02)

    threading.Thread(target=other_root, daemon=True).start()
    code, out, err = verb.run("s1")
    assert code == 1 and "cut applied" not in out


def test_a_status_whose_file_time_is_coarser_than_the_clock_still_confirms(verb):
    """A file system that rounds the modification time down must not hide a real answer."""
    verb.write_status([entry("s1")])

    def daemon_side():
        for _ in range(100):
            if verb.cuts.exists():
                verb.write_status([entry("s1", cut=True)])
                rounded = float(int(time.time())) - 2.0
                os.utime(verb.status, (rounded, rounded))
                return
            time.sleep(0.02)

    threading.Thread(target=daemon_side, daemon=True).start()
    code, out, err = verb.run("s1")
    assert (code, err) == (0, "")
    assert "cut applied: s1" in out


def test_a_status_the_daemon_wrote_before_the_cut_is_not_a_confirmation(verb):
    """The file is new, but the daemon's own beat time says it predates the append."""
    verb.write_status([entry("s1", cut=True)], beat=time.time() - 30)
    code, out, err = verb.run("s1")
    assert code == 1 and "cut applied" not in out
    assert "not confirmed" in err and "stop the service" in err


def test_a_status_with_a_beat_too_large_for_a_float_is_no_confirmation_and_no_crash(
    verb,
):
    verb.write_status([entry("s1")])

    def daemon_side():
        for _ in range(100):
            if verb.cuts.exists():
                verb.write_status([entry("s1", cut=True)], beat=10**400)
                return
            time.sleep(0.02)

    threading.Thread(target=daemon_side, daemon=True).start()
    code, out, err = verb.run("s1")
    assert code == 1 and "cut applied" not in out
    assert "not confirmed" in err


def test_the_verb_reports_a_cut_that_was_not_applied(verb):
    verb.write_status([entry("s1")])
    code, out, err = verb.run("s1")
    assert code == 1
    assert "the cut is written but not confirmed" in err


def test_the_verb_refuses_a_label_status_does_not_list(verb):
    verb.write_status([entry("s1")])
    code, out, err = verb.run("s9")
    assert (code, "status does not list s9" in err) == (1, True)
    assert not verb.cuts.exists()


@pytest.mark.parametrize("label", ["none", "p1"])
def test_the_verb_refuses_none_and_a_program_pool(verb, label):
    verb.write_status([entry("none", cap=None), entry("p1", program="feed")])
    code, out, err = verb.run(label)
    assert code == 1 and "stopping the service is the way" in err
    assert not verb.cuts.exists()


def test_the_verb_accepts_a_pool_with_a_bare_line(verb):
    verb.write_status([entry("detached", cap=400)])
    verb.run("detached")
    assert verb.cuts.read_text() == "detached\n"


def test_the_verb_refuses_a_label_outside_the_grammar(verb):
    code, out, err = verb.run("../x")
    assert code == 2 and "usage: keysteward cut-session" in err


def test_the_verb_refuses_inside_an_agent_session(verb, monkeypatch):
    monkeypatch.setenv("CLAUDECODE", "1")
    verb.write_status([entry("s1")])
    code, out, err = verb.run("s1")
    assert code == 1 and "the operator's act" in err
    assert not verb.cuts.exists()


def test_the_verb_refuses_without_a_terminal(verb, monkeypatch):
    from keysteward import session

    def no_terminal(extra=()):
        raise session.SessionRefusal(session.NO_TERMINAL)

    monkeypatch.setattr(session, "verify_start", no_terminal)
    verb.write_status([entry("s1")])
    code, out, err = verb.run("s1")
    assert code == 1 and "why=no-terminal" in err
    assert not verb.cuts.exists()


def test_the_verb_says_the_service_must_restart_when_the_file_is_over_its_bound(verb):
    verb.write_status([entry("s1")])
    verb.cuts.write_text("detached\n" * 400)
    os.chmod(verb.cuts, 0o600)
    code, out, err = verb.run("s1")
    assert code == 1 and "restart the service" in err


# ----------------------------------- the platform log -----------------------------------


def test_the_public_string_call_carries_the_public_marks():
    import ctypes

    text = ctypes.create_string_buffer(b"audit line")
    args = platlog.public_string_args(text)
    # Summary byte 2 marks public data; the descriptor 0x22 is a public string of
    # eight bytes. A call without them is shown as <private>.
    assert (args[0], args[1], args[2], args[3]) == (2, 1, 0x22, 8)
    assert len(args) == 12


class Sink:
    def __init__(self):
        self.got = []

    def __call__(self, category, line):
        self.got.append((category, line))


def settle(log, count, seconds=3.0):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if len(log._sink.got) >= count:
            return
        time.sleep(0.01)


def test_every_audit_and_grant_line_reaches_the_sink_with_the_same_text():
    sink = Sink()
    log = platlog.PlatformLog(sink)
    lines = [
        "audit 2026-01-01T00:00:00Z service=a pid=1 tool=t result=ok session=s1",
        "grant 2026-01-01T00:00:00Z session=s1 event=open kind=claude root=5",
        "grant 2026-01-01T00:00:00Z session=s1 event=cut kind=claude root=5",
    ]
    for line in lines:
        log.emit(platlog.category_of(line), line)
    settle(log, 3)
    assert sink.got == [("audit", lines[0]), ("grant", lines[1]), ("grant", lines[2])]
    log.close()


def test_a_line_other_than_audit_or_grant_has_no_category():
    assert platlog.category_of("limits reads_per_hour=600") is None
    assert platlog.category_of("audit-ish x") is None


def test_a_sink_that_raises_costs_one_entry_and_not_the_request():
    class Raises:
        def __call__(self, category, line):
            raise OSError("down")

    log = platlog.PlatformLog(Raises())
    started = time.monotonic()
    for index in range(5):
        log.emit("audit", f"audit {index}")
    assert time.monotonic() - started < 0.5
    deadline = time.monotonic() + 3
    while log.dropped < 5 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert log.dropped == 5
    log.close()


def test_a_blocked_sink_and_a_full_queue_never_make_emit_wait():
    gate = threading.Event()

    def blocked(category, line):
        gate.wait(5)

    log = platlog.PlatformLog(blocked, depth=4)
    started = time.monotonic()
    for index in range(50):
        log.emit("audit", f"audit {index}")
    assert time.monotonic() - started < 0.5
    assert log.dropped >= 40
    gate.set()
    log.close()


def test_the_drop_count_reaches_the_file_log_once_a_minute_by_the_heartbeat():
    clock = [1000.0]
    written = []
    log = platlog.PlatformLog(None, now=lambda: clock[0])
    log.report(written.append)
    assert written == []
    log._drop()
    log.report(written.append)
    log.report(written.append)
    clock[0] += 61
    log.report(written.append)
    assert written == ["platform-log-drop count=1", "platform-log-drop count=1"]


def test_without_a_platform_log_the_service_has_none_and_says_so(monkeypatch):
    monkeypatch.setattr(platlog, "make_sink", lambda: None)
    log = platlog.PlatformLog(platlog.make_sink())
    assert (log.present, log.status_word) == (False, "none")
    log.emit("audit", "audit x")
    assert log.dropped == 0


def test_the_journal_sink_is_absent_when_the_socket_is_absent(short_dir):
    assert platlog.journal_sink(str(short_dir / "no-journal")) is None


@pytest.mark.skipif(sys.platform == "win32", reason="Unix datagram")
def test_the_journal_sink_writes_a_native_entry_to_a_datagram_socket(
    short_dir, monkeypatch
):
    import socket as sock

    path = str(short_dir / "journal")
    server = sock.socket(sock.AF_UNIX, sock.SOCK_DGRAM)
    server.bind(path)
    server.settimeout(3)
    monkeypatch.setattr(sys, "platform", "linux")
    write = platlog.journal_sink(path)
    assert write is not None
    write("audit", "audit 2026 service=a session=s1")
    data = server.recv(4096).decode()
    server.close()
    assert "SYSLOG_IDENTIFIER=keysteward\n" in data
    assert "KEYSTEWARD_CATEGORY=audit\n" in data
    assert data.endswith("MESSAGE=audit 2026 service=a session=s1\n")


def open_fds():
    return sorted(os.listdir("/dev/fd"))


@pytest.mark.skipif(sys.platform == "win32", reason="Unix datagram")
def test_closing_the_platform_log_closes_the_journal_socket(short_dir, monkeypatch):
    import socket as sock

    path = str(short_dir / "journal")
    server = sock.socket(sock.AF_UNIX, sock.SOCK_DGRAM)
    server.bind(path)
    server.settimeout(3)
    monkeypatch.setattr(sys, "platform", "linux")
    before = open_fds()
    log = platlog.PlatformLog(platlog.journal_sink(path))
    log.emit("audit", "audit x")
    assert server.recv(4096)
    assert open_fds() != before
    log.close()
    assert open_fds() == before
    server.close()


@pytest.mark.skipif(sys.platform == "win32", reason="Unix datagram")
def test_a_journal_is_found_without_opening_a_socket(short_dir, monkeypatch):
    import socket as sock

    path = str(short_dir / "journal")
    server = sock.socket(sock.AF_UNIX, sock.SOCK_DGRAM)
    server.bind(path)

    def refuse(*args, **kwargs):
        raise AssertionError("a presence check opened a socket")

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(sock, "socket", refuse)
    assert platlog.journal_present(path)
    assert not platlog.journal_present(str(short_dir / "no-journal"))
    assert not platlog.journal_present(str(short_dir))
    monkeypatch.setattr(sys, "platform", "darwin")
    assert not platlog.journal_present(path)
    server.close()


@pytest.mark.skipif(sys.platform == "win32", reason="Unix datagram")
def test_check_finds_the_journal_without_opening_a_socket(
    homes,  # noqa: F811
    run_verb,  # noqa: F811
    short_dir,
    monkeypatch,
):
    import socket as sock

    from test_operator_check import plant_config

    path = str(short_dir / "journal")
    server = sock.socket(sock.AF_UNIX, sock.SOCK_DGRAM)
    server.bind(path)

    def refuse(*args, **kwargs):
        raise AssertionError("check opened a socket")

    _, config_home, _ = homes
    plant_config(config_home)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(platlog, "darwin_sink", lambda: None)
    monkeypatch.setattr(platlog, "JOURNAL_SOCKET", path)
    monkeypatch.setattr(sock, "socket", refuse)
    code, out, err = run_verb(["check"])
    assert code == 0, err
    assert "platform log: none" not in out
    server.close()


def test_the_file_is_written_before_the_platform_log_and_a_failing_sink_loses_nothing(
    monkeypatch,
):
    order = []

    class Recording:
        def emit(self, category, line):
            order.append(("platform", line))
            raise RuntimeError("sink down")

    written = []
    monkeypatch.setattr(
        daemon,
        "_sink",
        lambda text: (order.append(("file", text)), written.append(text)),
    )
    monkeypatch.setattr(daemon, "_platform", Recording())
    line = "audit 2026-01-01T00:00:00Z service=- pid=1 tool=none result=malformed session=-"
    with pytest.raises(RuntimeError):
        daemon._log(line)
    assert [kind for kind, _ in order] == ["file", "platform"]
    assert written == [f"keysteward: {line}"]


def test_a_key_shaped_string_in_a_field_never_reaches_the_sink(short_dir, monkeypatch):
    from grant_support import GrantRig, WorldVerifier, make_grants, session_world
    from test_broker import SENTINEL
    from test_unix_proxy import roundtrip

    sink = Sink()
    log = platlog.PlatformLog(sink)
    world = session_world()
    rig = GrantRig(short_dir, WorldVerifier(world, 102, 102), make_grants(world, []))
    lines = []

    def both(line):
        lines.append(line)
        category = platlog.category_of(line)
        if category:
            log.emit(category, line)

    rig.server._log = both

    class P:
        path = rig.path

    roundtrip(P, json.dumps({"v": 1, "service": f"{SENTINEL}-x"}).encode() + b"\n")
    roundtrip(P, json.dumps({"v": 1, "service": "gamma"}).encode() + b"\n")
    settle(log, 2)
    log.close()
    rig.server.stop()
    assert sink.got
    assert all(SENTINEL not in text for _, text in sink.got)


@pytest.mark.skipif(sys.platform != "darwin", reason="unified logging")
def test_the_macos_sink_writes_a_public_line_that_log_show_reads_back():
    import subprocess
    import uuid

    sink = platlog.darwin_sink()
    assert sink is not None
    token = f"probe-{uuid.uuid4().hex}"
    sink(
        "audit",
        f"audit 2026-01-01T00:00:00Z service=- pid=1 tool=none result=ok session=- {token}",
    )
    predicate = 'subsystem == "ai.ildan.keysteward" AND category == "audit"'
    found = ""
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline and token not in found:
        time.sleep(1)
        found = subprocess.run(
            [
                "/usr/bin/log",
                "show",
                "--last",
                "1m",
                "--predicate",
                predicate,
                "--style",
                "compact",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        ).stdout
    assert token in found
    assert "<private>" not in found.split(token)[0].splitlines()[-1]


def test_one_more_cut_that_would_pass_the_bound_is_refused_and_the_file_is_unchanged(
    short_dir,
):
    path = str(short_dir / "cuts")
    with open(path, "w") as handle:
        handle.write("detached\n" * 398)  # 3582 bytes, valid and under the bound
    os.chmod(path, 0o600)
    before = open(path).read()
    with pytest.raises(cutfile.CutFileError, match="over its size bound"):
        cutfile.append(path, OWN, cutfile.Cut("s1", 5, (9, 0)), 1)
    assert open(path).read() == before


def test_a_read_that_fails_after_the_open_is_a_cut_file_error_and_latches(
    short_dir, monkeypatch
):
    from grant_support import make_grants, session_world

    path = str(short_dir / "cuts")
    write_cut_file = open(path, "w")
    write_cut_file.write("detached\n")
    write_cut_file.close()
    os.chmod(path, 0o600)
    real_read = os.read

    def failing(fd, size):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(os, "read", failing)
    with pytest.raises(cutfile.CutFileError, match="cannot be read"):
        cutfile.read(path, OWN, 1)
    world = session_world()
    grants = make_grants(world, [], cuts_path=path)
    assert grants.carry() == []
    assert grants.latched
    monkeypatch.setattr(os, "read", real_read)
