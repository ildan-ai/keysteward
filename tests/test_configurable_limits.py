"""Call limits an operator can raise by setting, and a refusal that names the full one.

The code maximums sit far above real use, so raising a limit takes an edit and a
restart, not a release. They still bound a hostile config file.
"""

import json
import sys

import pytest

from grant_support import TOOL, make_grants, proc, session_world
from keysteward import cli
from keysteward import config as cfg
from keysteward import proxy as px
from keysteward.errors import BrokerError
from keysteward.session_cli import read_sessions
from test_proxy_rate_settings import (
    HOUR,
    MINUTE,
    NONE,
    SESSION,
    budgets,
    load,
    refusal,
    rig_for,
)
from test_read_limits import start_in_process
from test_session_config_cli import load as load_mixed
from test_win_proxy import RecordingSink, ScriptedSource, decode, header

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix broker")

# ------------------------------ the maximums ------------------------------


def test_the_proxy_rate_keys_reach_their_maximums(short_dir):
    config = load(
        short_dir, f"{HOUR} = 12000", f"{MINUTE} = 600", *budgets(session=6000)
    )
    assert (config.limits.per_hour, config.limits.per_service_per_minute) == (
        12000,
        600,
    )
    assert config.session_max_per_hour == 6000


@pytest.mark.parametrize("key, value, top", [(HOUR, 12001, 12000), (MINUTE, 601, 600)])
def test_one_above_a_proxy_rate_maximum_is_refused(short_dir, key, value, top):
    said = refusal(short_dir, f"{key} = {value}", *budgets())
    assert said == f"{key} must be a whole number from 1 to {top}"


@pytest.mark.parametrize("key", [SESSION, NONE])
def test_one_above_the_budget_maximum_is_refused(short_dir, key):
    assert load_mixed(short_dir, **{key: 6000}) is not None
    with pytest.raises(BrokerError) as info:
        load_mixed(short_dir, **{key: 6001})
    assert str(info.value) == f"{key} must be a whole number from 1 to 6000"


def test_the_home_values_load(short_dir):
    config = load(
        short_dir, f"{HOUR} = 4800", f"{MINUTE} = 180", *budgets(session=2400)
    )
    assert (config.limits.per_hour, config.session_max_per_hour) == (4800, 2400)


def test_status_reads_a_session_cap_above_the_old_maximum():
    entry = {
        "label": "s1",
        "kind": "claude",
        "root": 100,
        "started": [1, 0],
        "made": 1.0,
        "used": 2000,
        "cap": 2400,
        "services": ["alpha"],
        "cut": False,
        "program": None,
    }
    assert read_sessions({"sessions": [entry]})[0]["cap"] == 2400


# ------------------------- half of a raised hour, for every pool -------------------------


def half_message(key, half=2400):
    return (
        f"{key} must be at most {half}, half of the proxy's calls an hour, "
        "when the proxy rate is above the default"
    )


def test_the_no_session_pool_gets_at_most_half_of_a_raised_hour(short_dir):
    said = refusal(short_dir, f"{HOUR} = 4800", *budgets(session=2400, none=2401))
    assert said == half_message(NONE)


def test_the_no_session_pool_may_be_half_of_a_raised_hour(short_dir):
    config = load(short_dir, f"{HOUR} = 4800", *budgets(session=2400, none=2400))
    assert config.no_session_max_per_hour == 2400


def test_a_program_pool_gets_at_most_half_of_a_raised_hour(short_dir):
    path = load_path_with_program_budget(short_dir, 2401)
    with pytest.raises(BrokerError) as info:
        cfg.load_config(str(path))
    assert str(info.value) == half_message("sanctioned.my-llm-cli.max_per_hour")


def load_path_with_program_budget(directory, budget):
    from test_proxy_rate_settings import proxy_toml

    path = proxy_toml(directory, f"{HOUR} = 4800", *budgets(session=2400))
    text = path.read_text()
    assert "[sanctioned.my-llm-cli]" in text
    path.write_text(
        text.replace(
            "[sanctioned.my-llm-cli]",
            f"[sanctioned.my-llm-cli]\nmax_per_hour = {budget}",
        )
    )
    return path


# ------------------------------ the review before approval ------------------------------

MARK = " [above default]"


def printed(monkeypatch, short_dir, *lines):
    from test_proxy_rate_settings import proxy_toml

    events = start_in_process(monkeypatch, short_dir, proxy_toml(short_dir, *lines))
    assert cli.start() == 0
    before = events[: events.index(("launch",))]
    return [event[1] for event in before if event[0] == "out"]


def line_starting(lines, prefix):
    (found,) = [line for line in lines if line.startswith(prefix)]
    return found


def test_a_raised_limit_is_marked_before_the_approval(monkeypatch, short_dir):
    lines = printed(
        monkeypatch,
        short_dir,
        f"{HOUR} = 4800",
        *budgets(session=2400),
        "max_reads_per_hour = 900",
        "hand_out_max_per_hour = 40",
        "max_proxy_connections = 12",
        "proxy_idle_seconds = 300",
    )
    for prefix in (
        "proxy rate:",
        "session budget:",
        "limits:",
        "hand-out limit:",
        "proxy connections:",
        "proxy idle:",
    ):
        assert line_starting(lines, prefix).endswith(MARK), prefix


def test_nothing_is_marked_at_the_shipped_defaults(monkeypatch, short_dir):
    lines = printed(monkeypatch, short_dir, f"{SESSION} = 400", f"{NONE} = 200")
    assert not [line for line in lines if MARK.strip() in line]


# ------------------------------ the refusal names the bound ------------------------------


def answer(rig, service="alpha", grant=None, tool="tool"):
    sink = RecordingSink()
    rig.handler.handle(
        header(service=service),
        px.Stream(ScriptedSource(b"{}"), rig.clock),
        sink,
        tool=tool,
        pid=77,
        grant=grant,
    )
    return decode(sink.data)[0]


@pytest.mark.parametrize(
    "lines, bound",
    [
        (["[limits]", "per_hour = 1"], "hour"),
        (["[limits]", "per_service_per_minute = 1"], "service-minute"),
    ],
)
def test_a_refused_call_says_which_rate_was_full(short_dir, lines, bound):
    rig = rig_for(load(short_dir, *lines))
    assert answer(rig)["ok"] is True
    assert answer(rig) == {"ok": False, "code": "limit", "reason": bound}


@pytest.mark.parametrize(
    "held, code, bound",
    [
        (dict(connections=16, per_tool_connections=1), "limit", "program-connections"),
        (dict(connections=1, per_tool_connections=1), "busy", "broker-connections"),
    ],
)
def test_a_refusal_for_connections_says_which(held, code, bound):
    from test_proxy_limits_settings import hold, pinned_rig

    rig = pinned_rig(**held)
    hold(rig, "tool" if code == "limit" else "other", 1)
    sink = RecordingSink()
    rig.handler.handle(
        header(), px.Stream(ScriptedSource(b"{}")), sink, tool="tool", pid=1
    )
    assert decode(sink.data)[0] == {"ok": False, "code": code, "reason": bound}


def test_a_refused_session_says_it_was_its_own_hour(short_dir):
    world = session_world()
    grants = make_grants(world, [], session_cap=1)
    placed = grants.place(world.verdict(102, 102), "tool")
    rig = rig_for(load(short_dir))
    assert answer(rig, grant=placed)["ok"] is True
    refused = {"ok": False, "code": "limit", "reason": "session-hour"}
    assert answer(rig, grant=placed) == refused


def test_a_refused_pool_says_it_was_the_pool_hour(short_dir):
    world = session_world()
    world.table[310] = proc(310, 1, TOOL, started=(7, 0))
    grants = make_grants(world, [], none_cap=1)
    placed = grants.place(world.verdict(310, 310), "tool")
    rig = rig_for(load(short_dir))
    assert answer(rig, grant=placed)["ok"] is True
    refused = {"ok": False, "code": "limit", "reason": "pool-hour"}
    assert answer(rig, grant=placed) == refused


def test_the_reason_is_only_ever_a_word_of_the_closed_list():
    sink = RecordingSink()
    handler = px.ProxyHandler.__new__(px.ProxyHandler)
    handler._answer_code(sink, "limit", "alpha 2400 of 2400")
    handler._answer_code(sink, "peer-refused", "hour")
    assert [json.loads(line) for line in sink.data.splitlines()] == [
        {"ok": False, "code": "limit"},
        {"ok": False, "code": "peer-refused"},
    ]


def test_the_client_line_carries_the_reason():
    from keysteward.client_request import _refusal

    error = _refusal({"ok": False, "code": "limit", "reason": "session-hour"})
    assert str(error) == "keysteward refused the request (limit): session-hour"


def test_a_reply_that_names_no_bound_prints_as_before():
    from keysteward.client_request import _refusal

    error = _refusal({"ok": False, "code": "limit"})
    assert str(error) == "keysteward refused the request (limit)"


def test_the_wire_line_for_a_named_bound(short_dir):
    rig = rig_for(load(short_dir, "[limits]", "per_hour = 1"))
    answer(rig)
    sink = RecordingSink()
    rig.handler.handle(
        header(), px.Stream(ScriptedSource(b"{}"), rig.clock), sink, tool="tool", pid=1
    )
    assert sink.data == b'{"ok": false, "code": "limit", "reason": "hour"}\n'


@pytest.mark.parametrize("bound", ["idle", "total-time", "response-size"])
def test_a_time_or_size_bound_is_not_named_in_the_answer(bound):
    sink = RecordingSink()
    handler = px.ProxyHandler.__new__(px.ProxyHandler)
    handler._answer_code(sink, "limit", bound)
    assert json.loads(sink.data) == {"ok": False, "code": "limit"}
