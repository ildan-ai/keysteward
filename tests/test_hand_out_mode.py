"""The narrowed hand-out mode: the listing rule, the hourly bound for hand-out
services, the mode field on audit lines, the status grouping and the docs.

Every new name is reached at call time, so a missing name fails only the tests
that use it and the file still collects.
"""

# ruff: noqa: F811
# The fixtures `rig`, `homes` and `run_verb` are imported by name, so a test that
# takes one as an argument looks like a redefinition to the linter.

import json
import re
import time
from pathlib import Path
from typing import Any, Dict, List

import pytest

from keysteward import audit as kaudit
from keysteward import cli, daemon
from keysteward import config as cfg
from keysteward import ratelimit as kratelimit
from keysteward import server as kserver
from keysteward.errors import BrokerError
from test_broker import (  # noqa: F401
    FIVE,
    SENTINEL,
    SRC,
    AllowAll,
    loaded_table,
    rig,
    toml_text,
    write_config_text,
    write_tool,
)
from test_operator_check import common_umask, homes, run_verb  # noqa: F401
from test_read_limits import without_launcher_line
from test_unix_proxy import ToolVerifier, ask_v2
from test_win_proxy import decode, proxy_config
from transport import socket_transport_only
from winfakes import FakeUpstream, FakeUpstreamResponse

HAND_KEY = "hand_out_max_per_hour"
HAND_MESSAGE = "hand_out_max_per_hour must be a whole number from 1 to 1200"
REPO = Path(__file__).resolve().parent.parent
LISTING = (
    "{program} lists {hand} (hand-out) and {proxy} (proxy); a program that holds "
    "a proxy service cannot also be handed a key"
)
PROXY_TABLE = {
    "host": "api.example.com",
    "port": 443,
    "header": "Authorization",
    "value_format": "Bearer {key}",
}


def mixed_config(directory: Path, programs: Dict[str, List[str]], **top) -> Path:
    """A config with hand-out services H1 H2 and proxy services P1 P2.

    `programs` maps each listed program to the services it lists.
    """
    sanctioned = {
        name: {"path": str(write_tool(directory, name)), "services": listed}
        for name, listed in programs.items()
    }
    fields: Dict[str, Any] = {
        "services": ["H1", "H2", "P1", "P2"],
        "get_services": ["H1", "H2"],
        "sanctioned": sanctioned,
        "proxy": {"P1": PROXY_TABLE, "P2": PROXY_TABLE},
        **top,
    }
    return write_config_text(directory, toml_text(fields))


# -------- the listing rule at load --------


@pytest.mark.parametrize(
    "listed, hand, proxy",
    [
        (["H1", "P1"], "H1", "P1"),
        (["P1", "H1"], "H1", "P1"),
        (["P2", "P1", "H2", "H1"], "H2", "P2"),
    ],
    ids=["hand-first", "proxy-first", "longer-list"],
)
def test_a_program_listing_both_kinds_is_refused_in_either_order(
    short_dir, listed, hand, proxy
):
    path = mixed_config(short_dir, {"mixed": listed})
    with pytest.raises(BrokerError) as info:
        cfg.load_config(str(path))
    assert str(info.value) == LISTING.format(program="mixed", hand=hand, proxy=proxy)


def test_one_program_cannot_hide_behind_two_entries(short_dir):
    # The same executable under two names is refused, so a hand-out-only entry
    # and a proxy-only entry cannot name one program.
    tool = write_tool(short_dir, "shared")
    path = mixed_config(short_dir, {"one": ["H1"]})
    text = path.read_text() + (
        f'[sanctioned.two]\npath = "{tool}"\nservices = ["P1"]\n'
        f'[sanctioned.one2]\npath = "{short_dir / "one"}"\nservices = ["P2"]\n'
    )
    path.write_text(text)
    with pytest.raises(BrokerError, match="name the same program"):
        cfg.load_config(str(path))


def test_the_one_bad_program_among_several_is_named(short_dir):
    path = mixed_config(
        short_dir,
        {
            "fine-a": ["H1"],
            "fine-b": ["P1", "P2"],
            "bad": ["H2", "P2"],
            "fine-c": ["H2"],
        },
    )
    with pytest.raises(BrokerError) as info:
        cfg.load_config(str(path))
    assert str(info.value) == LISTING.format(program="bad", hand="H2", proxy="P2")


def test_a_message_holds_no_value_and_names_only_the_program_and_two_services(
    short_dir,
):
    path = mixed_config(short_dir, {"mixed": ["H1", "P1"]})
    with pytest.raises(BrokerError) as info:
        cfg.load_config(str(path))
    assert SENTINEL not in str(info.value)
    assert str(short_dir) not in str(info.value)


@pytest.mark.parametrize(
    "programs",
    [
        {"hands": ["H1", "H2"], "proxies": ["P1", "P2"]},
        {"hands": ["H1"]},
        {"proxies": ["P1"]},
    ],
    ids=["one-of-each", "hand-only", "proxy-only"],
)
def test_programs_with_one_kind_each_load(short_dir, programs):
    config = cfg.load_config(str(mixed_config(short_dir, programs)))
    assert set(config.scopes) == set(programs)


def test_a_hand_out_service_listed_for_no_program_is_not_an_error(short_dir):
    path = mixed_config(short_dir, {"proxies": ["P1"]})
    assert cfg.load_config(str(path)).get_services == ("H1", "H2")


# -------- the rule cannot be turned off --------


@pytest.mark.parametrize(
    "extra",
    [
        "allow_mixed = true",
        "allow_mixed_listing = true",
        "listing_rule = false",
        "mixed = true",
        "strict = false",
        "[listing]\nenforce = false",
    ],
)
def test_no_config_key_relaxes_the_listing_rule(short_dir, extra):
    base = mixed_config(short_dir, {"mixed": ["H1", "P1"]}).read_text()
    head, tail = base.split("\n", 1)
    text = f"{head}\n{extra}\n{tail}" if not extra.startswith("[") else base + extra
    path = write_config_text(short_dir, text)
    with pytest.raises(BrokerError):
        cfg.load_config(str(path))


def test_no_key_inside_a_program_entry_relaxes_the_rule(short_dir):
    path = mixed_config(short_dir, {"mixed": ["H1", "P1"]})
    path.write_text(path.read_text() + "allow_mixed = true\n")
    with pytest.raises(BrokerError):
        cfg.load_config(str(path))


@pytest.mark.parametrize(
    "name",
    [
        "KEYSTEWARD_ALLOW_MIXED",
        "KEYSTEWARD_ALLOW_MIXED_LISTING",
        "KEYSTEWARD_LISTING_RULE",
        "KEYSTEWARD_STRICT",
        "KEYSTEWARD_ALLOW_MIXED",
        "ALLOW_MIXED",
    ],
)
@pytest.mark.parametrize("value", ["1", "true", "off", "0"])
def test_no_variable_relaxes_the_listing_rule(short_dir, monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    path = mixed_config(short_dir, {"mixed": ["H1", "P1"]})
    with pytest.raises(BrokerError):
        cfg.load_config(str(path))


@pytest.mark.parametrize("verb", ["start", "check"])
@pytest.mark.parametrize(
    "flag", ["--allow-mixed", "--no-listing-rule", "--force", "--strict=false"]
)
def test_no_flag_relaxes_the_listing_rule(run_verb, homes, monkeypatch, verb, flag):
    _, config_home, _ = homes
    folder = config_home / "keysteward"
    folder.mkdir(parents=True)
    mixed_config(folder, {"mixed": ["H1", "P1"]})
    launched = []
    monkeypatch.setattr(cli, "_launch", lambda paths: launched.append(paths))
    code, out, err = run_verb([verb, flag])
    assert code == 2
    assert err.startswith("usage: ")
    assert launched == []
    assert "check: ok" not in out


# -------- start and check make the same refusal, before any approval --------


def plant_mixed(homes_value, programs):
    _, config_home, _ = homes_value
    folder = config_home / "keysteward"
    folder.mkdir(parents=True)
    return mixed_config(folder, programs)


def test_start_refuses_a_mixed_program_before_it_launches_anything(
    run_verb, homes, monkeypatch
):
    plant_mixed(homes, {"fine": ["H1"], "mixed": ["H2", "P1"]})
    launched = []
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    monkeypatch.setattr(cli, "_launch", lambda paths: launched.append(paths))
    code, out, err = run_verb(["start"])
    assert code == 1
    assert LISTING.format(program="mixed", hand="H2", proxy="P1") in err
    assert launched == []
    assert "sanctioned tools this start will serve" not in out


def test_check_refuses_a_mixed_program_with_the_same_line(run_verb, homes):
    plant_mixed(homes, {"fine": ["H1"], "mixed": ["H2", "P1"]})
    code, out, err = run_verb(["check"])
    assert code == 1
    assert LISTING.format(program="mixed", hand="H2", proxy="P1") in err
    assert "check: ok" not in out


def test_start_and_check_both_accept_programs_of_one_kind(run_verb, homes, monkeypatch):
    plant_mixed(homes, {"hands": ["H1", "H2"], "proxies": ["P1", "P2"]})
    code, out, err = run_verb(["check"])
    assert (code, out.splitlines()[-1]) == (0, "check: ok")
    assert LISTING.split(" lists")[0] not in err

    class Stopped(Exception):
        pass

    def launch(paths):
        raise Stopped

    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    monkeypatch.setattr(cli, "_launch", launch)
    with pytest.raises(Stopped):
        cli.start()


# -------- the hourly bound for hand-out services: the key --------


def test_the_constants_are_30_and_1200_in_code():
    assert kratelimit.HAND_OUT_PER_HOUR == 30
    assert kratelimit.HAND_OUT_CEILING == 1200
    assert kratelimit.HAND_OUT_KEY == HAND_KEY


def test_a_config_without_the_key_gets_the_default(short_dir):
    config = cfg.load_config(str(mixed_config(short_dir, {"hands": ["H1"]})))
    assert config.hand_out_max_per_hour == 30
    assert config.hand_out_source == "default"


@pytest.mark.parametrize("value", [1, 30, 60, 1200])
def test_the_key_accepts_one_to_twelve_hundred(short_dir, value):
    path = mixed_config(short_dir, {"hands": ["H1"]}, **{HAND_KEY: value})
    config = cfg.load_config(str(path))
    assert config.hand_out_max_per_hour == value
    assert config.hand_out_source == "config"


@pytest.mark.parametrize(
    "literal",
    ["0", "1201", "-1", "2000", '"30"', "30.0", "60.5", "true", "false", "[30]"],
)
def test_the_key_refuses_a_bad_value_and_never_clamps(short_dir, literal):
    path = mixed_config(short_dir, {"hands": ["H1"]})
    path.write_text(f"{HAND_KEY} = {literal}\n" + path.read_text())
    with pytest.raises(BrokerError) as info:
        cfg.load_config(str(path))
    assert str(info.value) == HAND_MESSAGE


def test_the_key_is_refused_on_windows_with_the_limits_reason(tmp_path, monkeypatch):
    from test_read_limits import windows_load
    from test_win_config import BASE
    from winfakes import FakeWin32

    monkeypatch.setattr(cfg, "PLATFORM", "win32")
    text = BASE.replace("user_sid", f"{HAND_KEY} = 7\nuser_sid", 1)
    with pytest.raises(BrokerError) as info:
        windows_load(tmp_path, text, FakeWin32())
    assert str(info.value) == (
        f"{HAND_KEY} is for macOS and Linux only; on Windows use [limits]"
    )


@pytest.mark.parametrize("value", [0, 1201, "30", 30.0, True, None, float("nan")])
def test_the_factory_refuses_what_the_config_refuses(value):
    with pytest.raises(BrokerError) as info:
        kratelimit.hand_out_limiter(value)
    assert str(info.value) == HAND_MESSAGE


def test_no_variable_or_table_raises_the_ceiling(short_dir, monkeypatch):
    for name in (
        "KEYSTEWARD_HAND_OUT_MAX_PER_HOUR",
        "HAND_OUT_MAX_PER_HOUR",
        "KEYSTEWARD_HAND_OUT_CEILING",
    ):
        monkeypatch.setenv(name, "100")
    config = cfg.load_config(str(mixed_config(short_dir, {"hands": ["H1"]})))
    assert config.hand_out_max_per_hour == 30
    path = mixed_config(short_dir, {"hands": ["H1"]})
    path.write_text(path.read_text() + "[limits]\nhand_out_hour = 100\n")
    with pytest.raises(BrokerError):
        cfg.load_config(str(path))
    assert kratelimit.HAND_OUT_CEILING == 1200


def test_the_constants_are_literals_in_code():
    text = (SRC / "ratelimit.py").read_text()
    assert re.search(r"^HAND_OUT_CEILING = 1200$", text, re.M)
    assert re.search(r"^HAND_OUT_PER_HOUR = 30$", text, re.M)


def test_a_server_refuses_a_limiter_built_past_the_ceiling(short_dir):
    class Past:
        limit = 1201

    class Lying:
        """Reports a good limit and admits everything."""

        limit = 1

        def admit_through(self, service, other):
            return None

    class Subclass(kratelimit.HourLimiter):
        """A subclass could override the check, so only the class itself serves."""

        def admit_through(self, service, other):
            return None

    for bad in (Past(), 0, object(), Lying(), Subclass(30)):
        with pytest.raises(BrokerError):
            kserver.Server(
                loaded_table(),
                AllowAll(),
                str(short_dir / "run" / "b.sock"),
                services=FIVE,
                log=lambda line: None,
                elapsed=lambda: 0.0,
                max_seconds=3600.0,
                scopes={"my-llm-cli": FIVE},
                get_services=FIVE,
                hand_out=bad,
            )


def test_the_daemon_builds_the_bound_through_the_factory_only():
    text = (SRC / "daemon.py").read_text()
    assert "hand_out_limiter(" in text
    assert "HourLimiter(" not in text


# -------- the hourly bound: the 31st read --------


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


@pytest.fixture
def hand_rig(short_dir):
    made = []

    def build(clock, limit=30, services=FIVE):
        from test_broker import Rig

        # A fresh run folder each time: the rig names its socket folder.
        built = Rig(
            short_dir,
            AllowAll(),
            clock=kratelimit.read_limiter(600, 30, now=clock),
            name=f"ho{len(made)}",
            services=services,
        )
        built.server._hand_out = kratelimit.hand_out_limiter(limit, now=clock)
        made.append(built)
        return built

    yield build
    for built in made:
        built.server.stop()


def spread(clock, built, service, count, step=10.0):
    """`count` reads of one service, `step` seconds apart, answers returned."""
    answers = []
    for _ in range(count):
        answers.append(built.get(service))
        clock.now += step
    return answers


def test_the_31st_read_of_one_service_in_an_hour_is_rate_limited(hand_rig):
    clock = Clock()
    built = hand_rig(clock)
    answers = spread(clock, built, FIVE[0], 31, step=100.0)
    assert [a["ok"] for a in answers[:30]] == [True] * 30
    assert answers[30] == {"ok": False, "code": "rate-limited"}
    assert built.lines[-1].endswith(
        " result=rate-limited limit=hand-out-hour session=-"
    )


def test_another_service_has_its_own_hand_out_count(hand_rig):
    clock = Clock()
    built = hand_rig(clock)
    spread(clock, built, FIVE[0], 31, step=100.0)
    assert built.get(FIVE[1])["ok"] is True


def test_the_count_is_a_trailing_hour(hand_rig):
    clock = Clock()
    built = hand_rig(clock)
    spread(clock, built, FIVE[0], 30, step=100.0)
    assert built.get(FIVE[0])["ok"] is False
    clock.now += 3600
    assert built.get(FIVE[0])["ok"] is True


def test_a_lower_configured_bound_applies(hand_rig):
    clock = Clock()
    built = hand_rig(clock, limit=3)
    answers = spread(clock, built, FIVE[0], 4, step=100.0)
    assert [a["ok"] for a in answers] == [True, True, True, False]


def test_concurrent_reads_never_pass_the_bound(hand_rig):
    import threading

    clock = Clock()
    built = hand_rig(clock, limit=5)
    answers = []

    def ask():
        answers.append(built.get(FIVE[0]))

    threads = [threading.Thread(target=ask) for _ in range(24)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sum(1 for a in answers if a["ok"]) == 5
    assert built.server._hand_out.usage() == {FIVE[0]: 5}


def test_two_servers_sharing_a_limiter_cannot_both_take_the_last_place():
    import threading

    clock = Clock()
    shared = kratelimit.hand_out_limiter(5, now=clock)
    read = kratelimit.read_limiter(600, 30, now=clock)
    answers = []

    def ask():
        answers.append(shared.admit_through("S", read.admit_why))

    threads = [threading.Thread(target=ask) for _ in range(40)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert answers.count(None) == 5
    assert set(answers) == {None, "hand-out-hour"}


def test_a_read_the_read_limiter_refuses_is_not_counted_against_the_hour(hand_rig):
    clock = Clock()
    built = hand_rig(clock, limit=30)
    built.server._limiter = kratelimit.read_limiter(2, 12, now=clock)
    answers = [built.get(FIVE[0]) for _ in range(6)]
    assert [a["ok"] for a in answers] == [True, True, False, False, False, False]
    assert built.server._hand_out.usage() == {FIVE[0]: 2}
    assert built.lines[-1].endswith("result=rate-limited limit=hour session=-")


def test_a_refused_hand_out_read_is_not_counted_against_the_other_limits(hand_rig):
    clock = Clock()
    built = hand_rig(clock, limit=2)
    spread(clock, built, FIVE[0], 2, step=100.0)
    for _ in range(50):
        assert built.get(FIVE[0])["ok"] is False
    hour_used, _ = built.server._limiter.usage()
    assert hour_used == 2
    assert built.server._hand_out.usage() == {FIVE[0]: 2}


def test_the_hourly_total_still_applies_under_the_hand_out_bound(short_dir):
    from test_broker import Rig

    clock = Clock()
    built = Rig(
        short_dir,
        AllowAll(),
        clock=kratelimit.read_limiter(2, 12, now=clock),
        name="total",
    )
    try:
        assert [built.get(s)["ok"] for s in FIVE[:3]] == [True, True, False]
        assert built.lines[-1].endswith("result=rate-limited limit=hour session=-")
    finally:
        built.server.stop()


# -------- a proxy request is not counted against the hand-out hour --------


@pytest.fixture
def mixed_server(short_dir):
    """alpha and beta are proxy services, gamma is hand-out."""
    from keysteward import proxy as px

    made = []

    def build(clock, limit=3):
        lines: List[str] = []
        table = loaded_table(("alpha", "beta", "gamma"))
        upstream = FakeUpstream(
            FakeUpstreamResponse(200, [("Content-Type", "text/plain")], [b"hi"])
        )
        config = proxy_config(services=("alpha", "beta", "gamma"))
        server = kserver.Server(
            table,
            ToolVerifier(),
            str(short_dir / f"m{len(made)}" / "b.sock"),
            services=("alpha", "beta", "gamma"),
            scopes={"tool": ("alpha", "beta"), "hands": ("gamma",)},
            get_services=("gamma",),
            log=lines.append,
            elapsed=lambda: 0.0,
            max_seconds=3600.0,
            hand_out=kratelimit.hand_out_limiter(limit, now=clock),
            proxy_factory=lambda log: px.ProxyHandler(
                config,
                table,
                connector=upstream,
                log=log,
                stamp=lambda: "T",
                resolver=lambda host, port: ["93.184.216.34"],
            ),
        )
        server.acquire()
        server.bind()
        made.append(server)

        class Built:
            pass

        built = Built()
        built.server, built.lines, built.path = server, lines, server._path
        return built

    yield build
    for server in made:
        server.stop()


@socket_transport_only
def test_proxy_requests_do_not_count_against_the_hand_out_hour(mixed_server):
    clock = Clock()
    built = mixed_server(clock, limit=3)
    # Far more proxy requests than the hand-out bound, on every proxy service.
    for _ in range(10):
        head, _, trailer = decode(ask_v2(built, body=b"{}", service="alpha"))
        assert head["ok"] is True and trailer == {"result": "ok"}
    assert built.server._hand_out.usage() == {}
    # The hand-out reads still have their whole bound.
    from test_broker import exchange

    def get():
        return exchange(
            built.path, json.dumps({"v": 1, "service": "gamma"}).encode() + b"\n"
        )

    # gamma is outside the proxy tool's scope, so the get comes from "hands".
    built.server._verifier = ToolVerifier("hands")
    assert [get()["ok"] for _ in range(3)] == [True, True, True]
    assert get() == {"ok": False, "code": "rate-limited"}
    assert built.lines[-1].endswith(
        " result=rate-limited limit=hand-out-hour session=-"
    )


# -------- the audit line: mode= --------

KV = re.compile(r"(\w+)=(\S*)")


def fields(line: str) -> Dict[str, str]:
    return dict(KV.findall(line))


def test_a_served_hand_out_read_carries_mode_hand_out_and_no_value(rig):
    built = rig()
    answer = built.get(FIVE[0])
    assert answer["ok"] is True
    (line,) = built.lines
    assert fields(line)["mode"] == "hand-out"
    assert fields(line)["result"] == "ok"
    assert SENTINEL not in line and answer["value"] not in line


def test_a_refused_hand_out_read_carries_the_mode_too(rig):
    built = rig(clock=kratelimit.read_limiter(1, 12))
    built.get(FIVE[0])
    built.get(FIVE[0])
    assert fields(built.lines[-1])["mode"] == "hand-out"
    assert built.lines[-1].endswith("result=rate-limited limit=hour session=-")


def test_the_old_fields_keep_their_order_and_meaning(rig):
    built = rig()
    built.get(FIVE[0])
    old = re.compile(
        r"^audit \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ service=\S+ pid=\d+ "
        r"(?:mode=\S+ )?tool=\S+ result=ok session=-$"
    )
    assert old.fullmatch(built.lines[0])
    # A consumer that splits on spaces and reads key=value pairs sees the same
    # old keys in the same order, with one more pair.
    keys = [part.split("=")[0] for part in built.lines[0].split()[2:]]
    assert [k for k in keys if k != "mode"] == [
        "service",
        "pid",
        "tool",
        "result",
        "session",
    ]
    assert built.lines[0].endswith(" tool=my-llm-cli result=ok session=-")


def test_a_line_that_names_no_mode_is_unchanged(rig):
    from test_read_limits import Refuse

    built = rig(Refuse())
    built.get(FIVE[0])
    built.get("NOPE")
    assert built.lines[0].endswith(" tool=none result=peer-refused session=-")
    assert built.lines[1].endswith(" tool=none result=unknown-service session=-")
    assert all("mode=" not in line for line in built.lines)


@socket_transport_only
def test_a_proxied_request_carries_mode_proxy_and_no_value_header_query_or_body(
    mixed_server,
):
    built = mixed_server(Clock())
    body = b'{"secret-body": "BODYMARK"}'
    ask_v2(
        built,
        body=body,
        service="alpha",
        path="/v1/things?token=QUERYMARK",
        headers={"Content-Type": "application/json", "anthropic-version": "HEADERMARK"},
    )
    (line,) = [x for x in built.lines if "service=alpha" in x]
    assert fields(line)["mode"] == "proxy"
    for mark in ("QUERYMARK", "HEADERMARK", "BODYMARK", SENTINEL, "Bearer"):
        assert mark not in line
    assert re.fullmatch(
        r"audit \S+ service=alpha pid=\d+ ppid=\d+ mode=proxy tool=\S+ method=\S+ "
        r"host=\S+ path=\S+ status=\d+ req=\d+ resp=\d+ ms=\d+ result=\S+ session=-",
        line,
    )
    assert line.endswith(" result=ok session=-")


def test_the_proxy_audit_line_carries_mode_proxy():
    from keysteward import proxy as px

    line = px.audit_line(
        "T",
        service="alpha",
        pid=1,
        ppid=2,
        tool="t",
        method="GET",
        host="h",
        path="/p",
        outcome=px.Outcome(),
        seconds=0.0,
    )
    assert fields(line)["mode"] == "proxy"
    assert [k for k in (p.split("=")[0] for p in line.split()[2:]) if k != "mode"] == [
        "service",
        "pid",
        "ppid",
        "tool",
        "method",
        "host",
        "path",
        "status",
        "req",
        "resp",
        "ms",
        "result",
        "session",
    ]


# -------- the start summary and the status file --------


def test_the_start_summary_prints_the_effective_bound(run_verb, homes):
    plant_mixed(homes, {"hands": ["H1"]})
    code, out, err = run_verb(["check"])
    assert code == 0
    assert "hand-out limit: 30 reads an hour per service (default, ceiling 1200)" in out


def test_the_start_summary_shows_a_configured_bound(run_verb, homes):
    plant_mixed_with(homes, {"hands": ["H1"]}, **{HAND_KEY: 12})
    code, out, err = run_verb(["check"])
    assert code == 0
    assert "hand-out limit: 12 reads an hour per service (config, ceiling 1200)" in out


def plant_mixed_with(homes_value, programs, **top):
    _, config_home, _ = homes_value
    folder = config_home / "keysteward"
    folder.mkdir(parents=True)
    return mixed_config(folder, programs, **top)


def write_status_file(short_dir, monkeypatch, extra):
    status = short_dir / "status"
    monkeypatch.setenv("KEYSTEWARD_STATUS", str(status))
    base = {
        "beat": time.time(),
        "cap_at": time.time() + 600,
        "services": ["H1", "P1", "H2"],
        "limits": {"hour": 600, "service_minute": 12},
        "hour_used": 2,
        "minute_used": {},
    }
    base.update(extra)
    status.write_text(json.dumps(base))
    status.chmod(0o600)


GOOD_GROUPS = {
    "modes": {"hand_out": ["H1", "H2"], "proxy": ["P1"]},
    "hand_out": {"limit": 30, "source": "default", "used": {"H1": 2}},
    "proxy_connections": {"limit": 8, "source": "default"},
}


def test_status_lists_hand_out_services_first_then_proxy_services(
    short_dir, monkeypatch, capsys
):
    write_status_file(short_dir, monkeypatch, GOOD_GROUPS)
    capsys.readouterr()
    assert cli.status() == 0
    lines = without_launcher_line(capsys.readouterr().out)
    assert lines[0].startswith("fresh: ")
    assert lines[1].startswith("budget: ")
    assert lines[2:] == [
        "hand-out services: H1, H2",
        "hand-out budget: 30 reads an hour per service (default, ceiling 1200); "
        "used: H1 2 (as of the last beat)",
        "proxy services: P1",
        "proxy connections: 8 at once (default, max 16)",
    ]


def test_status_without_the_new_fields_prints_what_it_printed_before(
    short_dir, monkeypatch, capsys
):
    write_status_file(short_dir, monkeypatch, {})
    capsys.readouterr()
    assert cli.status() == 0
    lines = without_launcher_line(capsys.readouterr().out)
    assert len(lines) == 2


@pytest.mark.parametrize(
    "extra",
    [
        {
            "modes": {"hand_out": ["H1"], "proxy": ["P1"]},
            "hand_out": GOOD_GROUPS["hand_out"],
        },
        {"modes": {"hand_out": ["H1"]}},
        {"modes": {"hand_out": ["H1", "H1"], "proxy": []}},
        {"modes": {"hand_out": ["H1"], "proxy": ["H1"]}},
        {"modes": {"hand_out": ["NOT-SERVED"], "proxy": []}},
        {"modes": {"hand_out": "H1", "proxy": []}},
        {**GOOD_GROUPS, "hand_out": {"limit": 1201, "source": "default", "used": {}}},
        {**GOOD_GROUPS, "hand_out": {"limit": 30, "source": "x", "used": {}}},
        {
            **GOOD_GROUPS,
            "hand_out": {"limit": 30, "source": "default", "used": {"P1": 1}},
        },
        {
            **GOOD_GROUPS,
            "hand_out": {"limit": 30, "source": "default", "used": {"H1": 31}},
        },
        {**GOOD_GROUPS, "hand_out": {"limit": 30, "source": "default"}},
        {"hand_out": GOOD_GROUPS["hand_out"]},
    ],
)
def test_a_status_file_with_a_bad_group_field_is_stale(
    short_dir, monkeypatch, capsys, extra
):
    write_status_file(short_dir, monkeypatch, extra)
    capsys.readouterr()
    assert cli.status() == 1
    assert "stale: the status file is unreadable" in capsys.readouterr().out


def test_the_daemon_budget_names_the_modes_and_the_hand_out_counts(short_dir):
    clock = Clock()
    config = cfg.load_config(
        str(
            mixed_config(
                short_dir, {"hands": ["H1"], "proxies": ["P1"]}, **{HAND_KEY: 9}
            )
        )
    )
    limiter = kratelimit.read_limiter(600, 12, now=clock)
    hand_out = kratelimit.hand_out_limiter(9, now=clock)
    assert hand_out.admit_through("H1", lambda service: None) is None
    assert hand_out.admit_through("H1", lambda service: None) is None
    data = daemon.status_budget(config, limiter, hand_out)
    assert data["modes"] == {"hand_out": ["H1", "H2"], "proxy": ["P1", "P2"]}
    assert data["hand_out"] == {"limit": 9, "source": "config", "used": {"H1": 2}}
    assert data["limits"] == {"hour": 600, "service_minute": 12}
    assert SENTINEL not in json.dumps(data)


def test_the_beat_file_holds_the_new_fields_and_no_value(short_dir):
    clock = Clock()
    config = cfg.load_config(str(mixed_config(short_dir, {"hands": ["H1"]})))
    status = short_dir / "beat"
    kaudit.beat_writer(
        str(status),
        time.time,
        lambda: ["H1"],
        lambda: time.time() + 600,
        budget=lambda: daemon.status_budget(
            config,
            kratelimit.read_limiter(600, 12, now=clock),
            kratelimit.hand_out_limiter(30, now=clock),
        ),
    )()
    data = json.loads(status.read_text())
    assert {"modes", "hand_out"} <= set(data)
    assert SENTINEL not in status.read_text()


# -------- a launcher's scope --------


@socket_transport_only
def test_a_hand_out_launcher_asking_for_a_service_outside_its_list_is_scope_refused(
    mixed_server,
):
    from test_broker import exchange

    built = mixed_server(Clock())
    built.server._verifier = ToolVerifier("hands")
    answer = exchange(
        built.path, json.dumps({"v": 1, "service": "alpha"}).encode() + b"\n"
    )
    assert answer == {"ok": False, "code": "peer-refused"}
    assert built.lines[-1].endswith(
        "tool=hands result=peer-refused why=scope session=-"
    )


# -------- the documents --------

README_SENTENCE = (
    "keysteward's guarantees end when it hands out a value. After a hand-out the "
    "receiving program holds the key and can copy it, log it or pass it on; the "
    "peer check, the scope and the limits applied to the request, not to what the "
    "program does next."
)


def squash(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def test_the_readme_has_the_section_and_the_sentence():
    body = (REPO / "README.md").read_text()
    assert "## What a hand-out gives up" in body
    assert README_SENTENCE in squash(body)


def test_the_threat_model_has_the_sentence_as_a_residual():
    body = (REPO / "docs" / "threat-model.md").read_text()
    assert README_SENTENCE in squash(body)
    assert "R262.Am13.2" in body


def test_the_readme_states_the_listing_rule_and_the_bound():
    body = squash((REPO / "README.md").read_text())
    assert "a program that holds a proxy service cannot also be handed a key" in body
    assert "hand_out_max_per_hour" in body
    assert "30" in body and "1,200" in body


def test_the_changelog_states_the_breaking_listing_rule():
    body = squash((REPO / "CHANGELOG.md").read_text())
    unreleased = body.split("## [0.2.0]")[0]
    assert "hand_out_max_per_hour" in unreleased
    assert "mode=hand-out" in unreleased and "mode=proxy" in unreleased
    assert "hand-out and a proxy service" in unreleased
