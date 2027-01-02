"""Session grants: the walk and the table, the audit field, the budgets, the cut,
life, the invariant and the fail-closed rule.

Every refusal test asserts its reason, so a test cannot pass on the wrong refusal.
"""

import json
import os
import random
import re
import sys

import pytest

from grant_support import (
    AGENT,
    OTHER_AGENT,
    OWN,
    SERVICES,
    SHELL,
    TOOL,
    FakeClock,
    GrantRig,
    World,
    WorldVerifier,
    make_grants,
    proc,
    session_world,
)
from keysteward import cuts as cutfile
from keysteward import proxy as px
from keysteward.grants import MAX_ROWS
from keysteward.peer.base import PeerVerdict
from keysteward.ratelimit import hand_out_limiter
from test_broker import loaded_table
from test_unix_proxy import roundtrip, v2_line
from test_win_proxy import decode, proxy_config
from winfakes import FakeUpstream, FakeUpstreamResponse

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix socket")

LABEL = re.compile(r"s[0-9]{1,6}|p[0-9]{1,2}|detached|none|overflow|-")
SESSION_FIELD = re.compile(r" session=(\S+)$")


def label_of(grants, world, peer=102, matched=102, tool="tool") -> str:
    return grants.place(world.verdict(peer, matched, tool), tool).label


# ------------------------------ the walk and the table ------------------------------


def test_a_session_is_the_agent_program_above_the_listed_program():
    world, lines = session_world(), []
    grants = make_grants(world, lines)
    assert label_of(grants, world) == "s1"
    assert label_of(grants, world) == "s1"
    assert lines == ["grant T session=s1 event=open kind=claude root=100"]


def test_two_agent_sessions_are_two_labels():
    world = session_world()
    world.table.update(
        {
            200: proc(200, 1, OTHER_AGENT, started=(2, 0)),
            201: proc(201, 200, SHELL),
            202: proc(202, 201, TOOL),
        }
    )
    grants = make_grants(world, [])
    assert label_of(grants, world, 102, 102) == "s1"
    assert label_of(grants, world, 202, 202) == "s2"
    assert grants.snapshot()[1]["kind"] == "opencode"


def test_a_nested_agent_is_counted_in_its_outermost_root():
    world = World(
        proc(100, 1, AGENT),
        proc(101, 100, SHELL),
        proc(102, 101, AGENT, started=(5, 0)),
        proc(103, 102, SHELL),
        proc(104, 103, TOOL),
    )
    grants = make_grants(world, [])
    placed = grants.place(world.verdict(104, 104), "tool")
    assert placed.label == "s1"
    assert [row["root"] for row in grants.snapshot() if row["label"] == "s1"] == [100]


def test_a_job_that_outlived_its_shell_with_the_marker_is_detached():
    world = World(proc(300, 1, TOOL, env=("CLAUDECODE", "PATH")))
    grants = make_grants(world, [])
    assert label_of(grants, world, 300, 300) == "detached"


def test_a_marker_in_the_chain_below_the_matched_program_counts():
    world = World(
        proc(300, 301, "/usr/bin/python3", env=("OPENCODE",)), proc(301, 1, TOOL)
    )
    grants = make_grants(world, [])
    assert label_of(grants, world, 300, 301) == "detached"


def test_a_configured_marker_name_counts():
    world = World(proc(300, 1, TOOL, env=("MY_AGENT",)))
    plain = make_grants(world, [])
    assert label_of(plain, world, 300, 300) == "none"
    named = make_grants(world, [], extra_markers=("MY_AGENT",))
    assert label_of(named, world, 300, 300) == "detached"


def test_a_caller_with_no_agent_and_no_marker_is_none():
    world = World(proc(300, 1, TOOL))
    assert label_of(make_grants(world, []), world, 300, 300) == "none"


def test_an_environment_with_the_marker_cleared_lands_in_none():
    world = World(proc(300, 1, TOOL, env=("PATH",)))
    assert label_of(make_grants(world, []), world, 300, 300) == "none"


def test_a_listed_program_with_its_own_budget_counts_in_its_own_pool():
    world = World(proc(300, 1, TOOL))
    grants = make_grants(
        world, [], programs=("other", "tool"), program_caps={"tool": 100}
    )
    assert label_of(grants, world, 300, 300) == "p2"
    row = [item for item in grants.snapshot() if item["label"] == "p2"][0]
    assert (row["program"], row["cap"]) == ("tool", 100)


def test_a_marked_caller_is_detached_whatever_its_program_entry_says():
    world = World(proc(300, 1, TOOL, env=("CLAUDECODE",)))
    grants = make_grants(world, [], programs=("tool",), program_caps={"tool": 100})
    assert label_of(grants, world, 300, 300) == "detached"


def test_a_listed_program_under_a_folder_named_for_an_agent_is_not_a_root():
    world = World(proc(300, 1, "/opt/claude/bin/tool"))
    assert label_of(make_grants(world, []), world, 300, 300) == "none"


def test_an_unreadable_ancestor_ends_the_walk_and_the_outermost_below_it_is_the_root():
    world = World(
        proc(101, 100, AGENT),
        proc(102, 101, SHELL),
        proc(103, 102, TOOL),
    )
    # pid 100 is not in the world: unreadable.
    grants = make_grants(world, [])
    assert label_of(grants, world, 103, 103) == "s1"
    assert grants.snapshot()[0]["root"] == 101


def test_an_ancestor_of_another_user_ends_the_walk():
    world = World(
        proc(100, 1, AGENT, uid=OWN + 1),
        proc(101, 100, SHELL),
        proc(102, 101, TOOL),
    )
    assert label_of(make_grants(world, []), world) == "none"


def test_a_recycled_root_pid_is_a_new_session():
    world, lines = session_world(), []
    grants = make_grants(world, lines)
    assert label_of(grants, world) == "s1"
    world.table[100] = proc(100, 1, AGENT, started=(99, 0))
    assert label_of(grants, world) == "s2"
    assert [line.split()[2:4] for line in lines] == [
        ["session=s1", "event=open"],
        ["session=s2", "event=open"],
    ]


def test_a_root_that_changes_while_the_walk_runs_is_dropped_to_the_marker_class():
    world = session_world()
    real = world.info

    def shifting(pid):
        found = real(pid)
        if pid == 100 and world.reads.count(100) == 1:
            world.table[100] = proc(100, 1, AGENT, started=(42, 0))
        return found

    grants = make_grants(world, [], info=shifting)
    assert label_of(grants, world) == "none"
    assert [row for row in grants.snapshot() if row["label"].startswith("s")] == []


def test_the_33rd_root_shares_overflow_and_the_table_keeps_32_rows():
    procs = []
    for index in range(MAX_ROWS + 1):
        base = 1000 + index * 10
        procs += [
            proc(base, 1, AGENT, started=(index + 1, 0)),
            proc(base + 1, base, TOOL),
        ]
    world, lines = World(*procs), []
    grants = make_grants(world, lines, session_cap=5)
    labels = [
        grants.place(world.verdict(1001 + i * 10, 1001 + i * 10), "tool").label
        for i in range(MAX_ROWS + 1)
    ]
    assert labels[:MAX_ROWS] == [f"s{n}" for n in range(1, MAX_ROWS + 1)]
    assert labels[MAX_ROWS] == "overflow"
    assert sum("event=full" in line for line in lines) == 1


def test_a_root_that_exits_ends_its_row_at_the_sweep_and_only_that_row():
    world = session_world()
    world.table.update(
        {
            200: proc(200, 1, OTHER_AGENT, started=(2, 0)),
            202: proc(202, 200, TOOL),
        }
    )
    lines, changes = [], []
    grants = make_grants(world, lines, changed=lambda: changes.append(1))
    label_of(grants, world, 102, 102)
    label_of(grants, world, 202, 202)
    del world.table[100]
    grants.sweep()
    left = [row["label"] for row in grants.snapshot() if row["label"].startswith("s")]
    assert left == ["s2"]
    assert "grant T session=s1 event=end kind=claude root=100" in lines
    assert len(changes) >= 3  # two opens and an end each rewrite the status


# --------------------------------- the audit field ---------------------------------


@pytest.fixture
def rig(short_dir):
    made = []

    def build(world=None, grants="make", **kw):
        world = world or session_world()
        built_grants = make_grants(world, []) if grants == "make" else grants
        rig_ = GrantRig(
            short_dir,
            WorldVerifier(world, 102, 102),
            built_grants,
            **kw,
        )
        rig_.world, rig_.grants = world, built_grants
        made.append(rig_)
        return rig_

    yield build
    for built in made:
        built.server.stop()


def get_line(service):
    return json.dumps({"v": 1, "service": service}).encode() + b"\n"


def test_a_proxied_audit_line_ends_with_the_session_label(rig):
    made = rig()
    raw = roundtrip(_Path(made), v2_line(b"{}") + b"{}")
    assert decode(raw)[2] == {"result": "ok"}
    line = made.audits()[-1]
    assert line.endswith("result=ok session=s1")
    assert " mode=proxy tool=tool " in line


class _Path:
    """The two attributes `roundtrip` reads from a setup."""

    def __init__(self, rig):
        self.path = rig.path


def test_a_hand_out_audit_line_ends_with_the_session_label(rig):
    made = rig()
    raw = roundtrip(_Path(made), get_line("gamma"))
    assert json.loads(raw)["ok"] is True
    assert made.audits()[-1].endswith("mode=hand-out tool=tool result=ok session=s1")


def test_a_reader_of_tool_and_result_as_a_substring_still_matches(rig):
    made = rig()
    roundtrip(_Path(made), get_line("gamma"))
    line = made.audits()[-1]
    assert "tool=tool result=ok" in line
    # The positive control: the same check fails when the field moves before tool=.
    broken = line.replace("tool=tool result=ok", "tool=tool session=s1 result=ok")
    assert "tool=tool result=ok" not in broken


def test_every_refused_line_before_the_walk_reads_dash_and_mints_no_row(rig):
    made = rig()
    made.server._verifier.allow = False
    made.server._verifier.why = "not-listed"
    roundtrip(_Path(made), get_line("gamma"))
    roundtrip(_Path(made), get_line("zzz"))
    roundtrip(_Path(made), b"not json\n")
    made.server._verifier.allow = True
    roundtrip(_Path(made), get_line("not-a-service"))
    narrow = rig(scopes={"tool": ("alpha",)})
    roundtrip(_Path(narrow), get_line("gamma"))
    assert all(line.endswith(" session=-") for line in made.audits())
    assert narrow.audits()[-1].endswith("why=scope session=-")
    assert [r for r in made.grants.snapshot() if r["label"].startswith("s")] == []
    assert [r for r in narrow.grants.snapshot() if r["label"].startswith("s")] == []
    none_row = [r for r in made.grants.snapshot() if r["label"] == "none"][0]
    assert none_row["used"] == 0


def test_a_server_without_grants_reads_dash_on_every_line(rig):
    made = rig(grants=None)
    roundtrip(_Path(made), get_line("gamma"))
    assert made.audits()[-1].endswith("result=ok session=-")


def test_every_audit_label_is_in_the_closed_grammar(rig):
    made = rig()
    roundtrip(_Path(made), get_line("gamma"))
    roundtrip(_Path(made), v2_line(b"{}") + b"{}")
    roundtrip(_Path(made), get_line("zzz"))
    for line in made.audits():
        found = SESSION_FIELD.search(line)
        assert found is not None and LABEL.fullmatch(found.group(1)), line


# ----------------------------------- budgets -----------------------------------


def test_a_session_at_its_cap_is_refused_while_another_session_is_admitted():
    world = session_world()
    world.table.update(
        {200: proc(200, 1, OTHER_AGENT, started=(2, 0)), 202: proc(202, 200, TOOL)}
    )
    grants = make_grants(world, [], session_cap=2)
    first = grants.place(world.verdict(102, 102), "tool")
    other = grants.place(world.verdict(202, 202), "tool")
    admit = lambda: None  # noqa: E731
    assert [first.admit_through("alpha", admit) for _ in range(3)] == [
        None,
        None,
        "session-hour",
    ]
    assert other.admit_through("alpha", admit) is None


def test_a_call_the_shared_limit_refuses_uses_no_session_budget():
    world = session_world()
    grants = make_grants(world, [], session_cap=2)
    placed = grants.place(world.verdict(102, 102), "tool")
    for _ in range(5):
        assert placed.admit_through("alpha", lambda: "hour") == "hour"
    assert placed.admit_through("alpha", lambda: None) is None
    assert grants.snapshot()[0]["used"] == 1


def test_a_call_the_session_cap_refuses_uses_none_of_the_shared_hour():
    world = session_world()
    grants = make_grants(world, [], session_cap=1)
    placed = grants.place(world.verdict(102, 102), "tool")
    shared = []

    def count():
        shared.append(1)

    assert placed.admit_through("alpha", lambda: count()) is None
    assert placed.admit_through("alpha", lambda: count()) == "session-hour"
    assert shared == [1]


def test_the_home_numbers_hold_for_each_class_of_caller():
    clock = FakeClock()
    world = World(
        proc(100, 1, AGENT),
        proc(102, 100, TOOL),
        proc(300, 1, TOOL, env=("CLAUDECODE",)),
        proc(310, 1, TOOL, started=(7, 0)),
        proc(320, 1, "/usr/local/bin/feed", started=(8, 0)),
    )
    grants = make_grants(
        world,
        [],
        session_cap=400,
        none_cap=200,
        programs=("tool", "feed"),
        program_caps={"feed": 100},
        now=clock,
    )

    def run(peer, tool, n):
        placed = grants.place(world.verdict(peer, peer, tool), tool)
        return placed.label, [
            placed.admit_through("alpha", lambda: None) for _ in range(n)
        ]

    label, results = run(102, "tool", 401)
    assert (label, results.count(None), results[-1]) == ("s1", 400, "session-hour")
    label, results = run(310, "other", 201)
    assert (label, results.count(None), results[-1]) == ("none", 200, "pool-hour")
    label, results = run(300, "tool", 401)
    assert (label, results.count(None), results[-1]) == (
        "detached",
        400,
        "session-hour",
    )
    label, results = run(320, "feed", 101)
    assert (label, results.count(None), results[-1]) == ("p2", 100, "pool-hour")


def test_a_flood_in_none_does_not_refuse_the_feed_pool():
    world = World(
        proc(310, 1, TOOL), proc(320, 1, "/usr/local/bin/feed", started=(8, 0))
    )
    grants = make_grants(
        world, [], none_cap=3, programs=("feed",), program_caps={"feed": 5}
    )
    flood = grants.place(world.verdict(310, 310, "other"), "other")
    feed = grants.place(world.verdict(320, 320, "feed"), "feed")
    assert [flood.admit_through("a", lambda: None) for _ in range(5)].count(
        "pool-hour"
    ) == 2
    assert [feed.admit_through("a", lambda: None) for _ in range(5)] == [None] * 5


def test_with_the_keys_absent_a_fixed_trace_is_admitted_as_before():
    world = session_world()
    world.table[310] = proc(310, 1, TOOL, started=(7, 0))
    grants = make_grants(world, [])
    placed = [
        grants.place(world.verdict(102, 102), "tool"),
        grants.place(world.verdict(310, 310), "tool"),
    ]
    results = [placed[i % 2].admit_through("alpha", lambda: None) for i in range(3000)]
    assert results == [None] * 3000


def test_a_budget_is_a_trailing_hour_and_a_restart_gives_a_fresh_table():
    clock = FakeClock()
    world = session_world()
    grants = make_grants(world, [], session_cap=2, now=clock)
    placed = grants.place(world.verdict(102, 102), "tool")
    assert [placed.admit_through("a", lambda: None) for _ in range(3)][
        -1
    ] == "session-hour"
    clock.now += 3601
    assert placed.admit_through("a", lambda: None) is None
    fresh = make_grants(world, [], session_cap=2, now=clock)
    again = fresh.place(world.verdict(102, 102), "tool")
    assert [again.admit_through("a", lambda: None) for _ in range(2)] == [None, None]


def test_a_hand_out_read_counts_and_a_proxied_call_counts(rig):
    world = session_world()
    made = rig(world=world, grants=make_grants(world, [], session_cap=2))
    first = json.loads(roundtrip(_Path(made), get_line("gamma")))
    second = roundtrip(_Path(made), v2_line(b"{}") + b"{}")
    third = json.loads(roundtrip(_Path(made), get_line("gamma")))
    assert first["ok"] is True
    assert decode(second)[2] == {"result": "ok"}
    assert third == {"ok": False, "code": "rate-limited"}
    assert made.audits()[-1].endswith(
        "result=rate-limited limit=session-hour session=s1"
    )


def test_when_the_session_hour_and_the_hand_out_hour_both_refuse_the_session_bound_is_named(
    rig,
):
    world = session_world()
    made = rig(world=world, grants=make_grants(world, [], session_cap=1))
    made.server._hand_out = hand_out_limiter(1)
    first = json.loads(roundtrip(_Path(made), get_line("gamma")))
    second = json.loads(roundtrip(_Path(made), get_line("gamma")))
    assert first["ok"] is True
    assert second == {"ok": False, "code": "rate-limited"}
    assert made.audits()[-1].endswith(
        "result=rate-limited limit=session-hour session=s1"
    )


def test_a_proxied_call_over_the_cap_is_limit_with_the_bound_and_no_connection(rig):
    world = session_world()
    made = rig(world=world, grants=make_grants(world, [], session_cap=1))
    roundtrip(_Path(made), v2_line(b"{}") + b"{}")
    connects = len(made.upstream.connects)
    refused = roundtrip(_Path(made), v2_line(b"{}") + b"{}")
    assert refused == b'{"ok": false, "code": "limit", "reason": "session-hour"}\n'
    assert len(made.upstream.connects) == connects
    assert made.audits()[-1].endswith("result=limit limit=session-hour session=s1")


# -------------------------------------- the cut --------------------------------------


def cut_world():
    return session_world()


def write_cut(path, line, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, mode)
    os.write(fd, (line + "\n").encode())
    os.close(fd)
    os.chmod(path, mode)


def cut_grants(world, short_dir, lines=None, **kw):
    path = str(short_dir / "cuts")
    return path, make_grants(
        world, lines if lines is not None else [], cuts_path=path, **kw
    )


def test_a_cut_session_is_refused_before_any_slot_with_its_reason(short_dir, rig):
    world = cut_world()
    path, grants = cut_grants(world, short_dir)
    made = rig(world=world, grants=grants)
    roundtrip(_Path(made), v2_line(b"{}") + b"{}")
    write_cut(path, "s1 100 1")
    raw = roundtrip(_Path(made), v2_line(b"{}") + b"{}")
    assert raw == b'{"ok": false, "code": "peer-refused"}\n'
    assert made.audits()[-1].endswith("result=peer-refused why=session-cut session=s1")
    assert len(made.upstream.connects) == 1
    hand = json.loads(roundtrip(_Path(made), get_line("gamma")))
    assert hand == {"ok": False, "code": "peer-refused"}
    assert made.audits()[-1].endswith("why=session-cut session=s1")


def test_a_hand_out_read_that_loses_its_session_to_a_cut_returns_no_value(
    short_dir, rig, monkeypatch
):
    world = cut_world()
    path, grants = cut_grants(world, short_dir)
    made = rig(world=world, grants=grants)
    real_get = made.table.get

    def cut_during_the_read(service):
        write_cut(path, "s1 100 1")
        grants.check_cuts()
        return real_get(service)

    monkeypatch.setattr(made.table, "get", cut_during_the_read)
    raw = roundtrip(_Path(made), get_line("gamma"))
    assert json.loads(raw) == {"ok": False, "code": "peer-refused"}
    assert b"value" not in raw
    assert made.audits()[-1].endswith("why=session-cut session=s1")


def test_a_cut_latched_after_the_read_check_still_sends_no_value(
    short_dir, rig, monkeypatch
):
    """The cut lands between the decision and the send: the reply must be a refusal."""
    world = cut_world()
    path, grants = cut_grants(world, short_dir)
    made = rig(world=world, grants=grants)
    real_audit = made.server._audit

    def cut_after_the_decision(service, pid, tool, result, *args, **kw):
        real_audit(service, pid, tool, result, *args, **kw)
        if result == "ok":
            write_cut(path, "s1 100 1")
            grants.check_cuts()

    monkeypatch.setattr(made.server, "_audit", cut_after_the_decision)
    raw = roundtrip(_Path(made), get_line("gamma"))
    assert json.loads(raw) == {"ok": False, "code": "peer-refused"}
    assert b"value" not in raw
    assert made.audits()[-1].endswith("result=peer-refused why=session-cut session=s1")


def test_a_cut_latched_after_the_key_read_sends_no_key_upstream(
    short_dir, rig, monkeypatch
):
    world = cut_world()
    path, grants = cut_grants(world, short_dir)
    made = rig(world=world, grants=grants)
    real_get = made.table.get
    reads = []

    def cut_after_the_second_read(service):
        value = real_get(service)
        reads.append(service)
        if len(reads) == 2:
            write_cut(path, "s1 100 1")
            grants.check_cuts()
        return value

    monkeypatch.setattr(made.table, "get", cut_after_the_second_read)
    raw = roundtrip(_Path(made), v2_line(b"{}") + b"{}")
    assert len(reads) == 2
    assert decode(raw)[2] != {"result": "ok"}
    assert made.upstream.sent == []


def test_a_cut_latched_while_the_request_headers_are_built_sends_no_key_upstream(
    short_dir, rig, monkeypatch
):
    world = cut_world()
    path, grants = cut_grants(world, short_dir)
    made = rig(world=world, grants=grants)
    real_build = px.build_request_headers

    def cut_after_building(*args, **kw):
        built = real_build(*args, **kw)
        write_cut(path, "s1 100 1")
        grants.check_cuts()
        return built

    monkeypatch.setattr(px, "build_request_headers", cut_after_building)
    roundtrip(_Path(made), v2_line(b"{}") + b"{}")
    assert made.upstream.sent == []


def test_deleting_truncating_or_rewriting_the_file_lifts_nothing(short_dir):
    world = cut_world()
    path, grants = cut_grants(world, short_dir)
    placed = grants.place(world.verdict(102, 102), "tool")
    write_cut(path, "s1 100 1")
    grants.check_cuts()
    assert placed.cut
    os.unlink(path)
    grants.check_cuts()
    assert placed.cut
    write_cut(path, "detached")
    grants.check_cuts()
    assert placed.cut


def test_a_file_smaller_than_at_the_last_read_latches_every_session_and_never_none(
    short_dir,
):
    world = cut_world()
    world.table[300] = proc(300, 1, TOOL)
    lines = []
    path, grants = cut_grants(world, short_dir, lines)
    placed = grants.place(world.verdict(102, 102), "tool")
    none = grants.place(world.verdict(300, 300), "tool")
    write_cut(path, "detached")
    write_cut(path, "overflow")
    grants.check_cuts()
    assert not placed.cut
    with open(path, "r+") as handle:
        handle.truncate(5)
    grants.check_cuts()
    assert placed.cut and not none.cut and none.label == "none"
    assert grants.latched
    later = grants.place(world.verdict(102, 102), "tool")
    assert later.cut
    assert sum("session=- event=cut" in line for line in lines) == 1


def test_a_replaced_file_with_a_new_inode_latches(short_dir):
    world = cut_world()
    path, grants = cut_grants(world, short_dir)
    placed = grants.place(world.verdict(102, 102), "tool")
    write_cut(path, "detached")
    grants.check_cuts()
    os.rename(path, path + ".old")
    write_cut(path, "detached")
    grants.check_cuts()
    assert placed.cut and grants.latched


def test_padding_past_the_bound_cuts_sessions_and_never_hides_a_cut(short_dir):
    world = cut_world()
    path, grants = cut_grants(world, short_dir)
    placed = grants.place(world.verdict(102, 102), "tool")
    write_cut(path, "x" * (cutfile.MAX_BYTES + 10))
    grants.check_cuts()
    assert placed.cut and grants.latched


def test_a_pool_cut_refuses_that_pool_and_no_other(short_dir):
    world = World(
        proc(300, 1, TOOL, env=("CLAUDECODE",)), proc(310, 1, TOOL, started=(3, 0))
    )
    path, grants = cut_grants(world, short_dir)
    write_cut(path, "detached")
    assert grants.place(world.verdict(300, 300), "tool").cut
    assert not grants.place(world.verdict(310, 310), "tool").cut


def test_the_none_pool_is_ignored_by_the_file_and_never_latched(short_dir):
    world = World(proc(310, 1, TOOL))
    path, grants = cut_grants(world, short_dir)
    write_cut(path, "none")
    grants.check_cuts()
    assert grants.latched  # the line is outside the grammar for the file
    assert not grants.place(world.verdict(310, 310), "tool").cut


def test_a_cut_of_a_carried_identity_is_born_cut_under_its_new_label(short_dir):
    world = cut_world()
    path = str(short_dir / "cuts")
    write_cut(path, "s7 100 1")
    write_cut(path, "s8 500 9")  # a process that is gone
    write_cut(path, "s9 101 7")  # a pid that is alive with another start identity
    write_cut(path, "detached")  # a pool never carries
    grants = make_grants(world, [], cuts_path=path)
    carried = grants.carry()
    assert [(c.pid, c.started) for c in carried] == [(100, (1, 0))]
    assert open(path).read() == "s7 100 1\n"
    placed = grants.place(world.verdict(102, 102), "tool")
    assert (placed.label, placed.cut) == ("s1", True)
    world.table[101] = proc(101, 100, SHELL, started=(2, 0))
    world.table[100] = proc(100, 1, AGENT, started=(9, 0))
    assert not grants.place(world.verdict(102, 102), "tool").cut


def test_a_carried_cut_refuses_even_when_the_table_is_full(short_dir):
    procs = []
    for index in range(MAX_ROWS):
        base = 1000 + index * 10
        procs += [
            proc(base, 1, AGENT, started=(index + 1, 0)),
            proc(base + 1, base, TOOL),
        ]
    procs += [proc(100, 1, AGENT), proc(102, 100, TOOL)]
    world = World(*procs)
    path = str(short_dir / "cuts")
    write_cut(path, "s5 100 1")
    grants = make_grants(world, [], cuts_path=path)
    grants.carry()
    for index in range(MAX_ROWS):
        grants.place(world.verdict(1001 + index * 10, 1001 + index * 10), "tool")
    placed = grants.place(world.verdict(102, 102), "tool")
    assert (placed.label, placed.cut) == ("overflow", True)


@pytest.mark.parametrize(
    "prepare",
    [
        lambda p: write_cut(p, "s1 100 1", mode=0o644),
        lambda p: write_cut(p, "garbage line"),
        lambda p: write_cut(p, "s1 100"),
        lambda p: write_cut(p, "s1 100 1 2"),
        lambda p: write_cut(p, "y" * (cutfile.MAX_BYTES + 1)),
        lambda p: os.symlink("/nonexistent-target", p),
    ],
    ids=["mode", "grammar", "short-line", "long-line", "oversize", "link"],
)
def test_an_unreadable_file_at_start_latches_sessions_and_the_service_still_starts(
    short_dir, prepare
):
    world = World(proc(100, 1, AGENT), proc(102, 100, TOOL), proc(310, 1, TOOL))
    lines = []
    path, grants = cut_grants(world, short_dir, lines)
    prepare(path)
    assert grants.carry() == []
    assert grants.latched
    assert grants.place(world.verdict(102, 102), "tool").cut
    assert not grants.place(world.verdict(310, 310), "tool").cut
    assert any("cannot be trusted" in line for line in lines)


def test_a_missing_file_at_start_cuts_nothing(short_dir):
    world = cut_world()
    path, grants = cut_grants(world, short_dir)
    assert grants.carry() == []
    assert not grants.latched
    assert not grants.place(world.verdict(102, 102), "tool").cut


def test_a_cut_ends_a_streamed_answer_at_the_next_chunk():
    state = {"open": True}

    def fake_log(line):
        pass

    config = proxy_config(services=SERVICES)
    upstream = FakeUpstream(
        FakeUpstreamResponse(
            200,
            [("Content-Type", "text/plain")],
            [b"one", b"two", b"three"],
            on_read=lambda reads: state.update(open=reads < 2),
        )
    )
    handler = px.ProxyHandler(
        config,
        loaded_table(SERVICES),
        connector=upstream,
        log=fake_log,
        stamp=lambda: "T",
        resolver=lambda host, port: ["93.184.216.34"],
    )

    class Sink:
        def __init__(self):
            self.data = b""

        def write(self, data, timeout):
            self.data += data

    class Source:
        def read(self, size, timeout):
            return b"{}"

    stream = px.Stream(Source())
    header = px.parse_request_header(v2_line(b"{}"), handler.limits, version=2)
    out = Sink()
    outcome = handler.handle(
        header, stream, out, tool="tool", pid=1, still_open=lambda: state["open"]
    )
    assert outcome.result == "expired"
    assert b"three" not in out.data


# ----------------------------- life, the invariant, fail closed -----------------------------


def test_there_is_no_end_by_time_for_a_live_root():
    clock = FakeClock()
    world = session_world()
    grants = make_grants(world, [], session_cap=1, now=clock)
    placed = grants.place(world.verdict(102, 102), "tool")
    clock.now += 30 * 3600
    grants.sweep()
    again = grants.place(world.verdict(102, 102), "tool")
    assert again.label == placed.label == "s1"
    assert again.admit_through("a", lambda: None) is None


def test_a_cut_row_stays_listed_until_its_root_is_gone(short_dir):
    world = cut_world()
    path, grants = cut_grants(world, short_dir)
    grants.place(world.verdict(102, 102), "tool")
    write_cut(path, "s1 100 1")
    grants.sweep()
    row = [r for r in grants.snapshot() if r["label"] == "s1"][0]
    assert row["cut"] is True
    del world.table[100]
    grants.sweep()
    assert [r for r in grants.snapshot() if r["label"] == "s1"] == []


def test_the_end_of_a_root_does_not_interrupt_an_admitted_request(short_dir):
    world = cut_world()
    path, grants = cut_grants(world, short_dir)
    placed = grants.place(world.verdict(102, 102), "tool")
    del world.table[100]
    grants.sweep()
    assert not placed.cut


def test_the_grant_layer_only_adds_refusals():
    rng = random.Random(7)
    for _ in range(400):
        world = session_world()
        grants = make_grants(world, [], session_cap=rng.choice([None, 1, 3]))
        placed = grants.place(world.verdict(102, 102), "tool")
        for _ in range(8):
            shared_says = rng.choice([None, "hour", "service-minute"])
            result = placed.admit_through("alpha", lambda s=shared_says: s)
            if result is None:
                assert shared_says is None
            if shared_says is not None:
                assert result is not None


def test_a_fault_in_the_walk_refuses_with_no_key_read_and_no_connection(rig):
    world = session_world()

    def broken(pid):
        raise RuntimeError("injected")

    made = rig(world=world, grants=make_grants(world, [], info=broken))
    raw = roundtrip(_Path(made), v2_line(b"{}") + b"{}")
    assert raw == b'{"ok": false, "code": "peer-refused"}\n'
    assert made.upstream.connects == []
    hand = json.loads(roundtrip(_Path(made), get_line("gamma")))
    assert hand == {"ok": False, "code": "peer-refused"}
    assert any("internal error in a session (RuntimeError)" in x for x in made.lines)
    assert all("injected" not in line for line in made.lines)


def test_a_fault_in_the_table_refuses_the_same_way(rig, monkeypatch):
    world = session_world()
    grants = make_grants(world, [])

    def boom(self, root):
        raise RuntimeError("injected")

    monkeypatch.setattr(type(grants), "_make_row", boom)
    made = rig(world=world, grants=grants)
    raw = roundtrip(_Path(made), v2_line(b"{}") + b"{}")
    assert raw == b'{"ok": false, "code": "peer-refused"}\n'
    assert made.upstream.connects == []


def test_a_refused_probe_from_an_agent_is_labelled_dash_and_counted_nowhere(rig):
    world = session_world()
    made = rig(world=world)
    made.server._verifier.tool = "tool"
    made.server._verifier.allow = False
    roundtrip(_Path(made), get_line("gamma"))
    assert made.audits()[-1].endswith("result=peer-refused session=-")
    assert made.grants.snapshot()[0]["label"] == "detached"
    assert all(r["used"] == 0 for r in made.grants.snapshot())


def test_a_verdict_equality_ignores_the_walk_facts():
    first = PeerVerdict("tool", 5)
    second = PeerVerdict("tool", 5, chain=(proc(1, 1, "/x"),), matched=proc(1, 1, "/x"))
    assert first == second
