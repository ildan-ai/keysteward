"""Session ancestry checks: the parent-chain walk and the agent-path rule.

The walk uses a stand-in reader over explicit pid tables, so nothing here
touches the real process table.
"""

import sys

import pytest

REAL_SESSION_CHECKS = True

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="the session checks are POSIX only"
)

SELF = 10_000
INIT = 1
MY_UID = 4242
OTHER_UID = 4243
CLEAN = "/bin/sh"
AGENT = "/usr/local/bin/claude"
VERSIONED_AGENT = "/a/claude/versions/2.1.5"


def ancestor_chain(depth, agent_at=None, ends_at_init=False):
    """A pid table for `depth` ancestors of SELF at depths 1..depth.

    Depth d lives at pid SELF + d, except the last one when it is pid 1.
    `agent_at` marks the one depth whose executable is an agent program.
    """
    specs = {}
    for step in range(1, depth + 1):
        last = step == depth
        pid = INIT if (last and ends_at_init) else SELF + step
        if pid == INIT:
            ppid = 0
        elif last:
            ppid = INIT
        else:
            # The ppid is the next step's pid, which is init itself when the
            # next step is the last one of an init-terminated chain.
            ppid = INIT if (step + 1 == depth and ends_at_init) else SELF + step + 1
        specs[pid] = (AGENT if step == agent_at else CLEAN, ppid, MY_UID)
    return specs


def reader_for(specs, missing=None):
    """A stand-in reader over the table; unknown pids answer `missing`."""

    def reader(pid):
        from keysteward import session

        if pid in specs:
            path, ppid, uid = specs[pid]
            return session.ProcFacts(path, ppid, uid, 0)
        return missing

    return reader


def check(specs, extra_programs=(), uid=MY_UID, missing=None, start_pid=None):
    """Run the real walk over the table and return the refusal reason, if any.

    The walk begins at depth 1, whose pid is SELF + 1 when the table holds it
    and init otherwise; `start_pid` overrides that for tables with neither.
    """
    from keysteward import session

    if start_pid is None:
        start_pid = SELF + 1 if SELF + 1 in specs else INIT
    try:
        session.check_ancestry(
            extra_programs,
            reader=reader_for(specs, missing),
            start_pid=start_pid,
            uid=uid,
        )
    except session.SessionRefusal as exc:
        return exc.why
    return None


@pytest.mark.parametrize("depth", [1, 8, 64])
def test_an_agent_ancestor_at_depth_refuses(depth):
    assert check(ancestor_chain(depth, agent_at=depth)) == "agent-ancestor"


@pytest.mark.parametrize("depth", [1, 8, 64])
def test_clean_ancestors_up_to_init_pass(depth):
    assert check(ancestor_chain(depth, ends_at_init=True)) is None


def test_an_agent_ancestor_at_depth_65_is_out_of_the_walk_so_unreadable():
    assert check(ancestor_chain(65, agent_at=65)) == "unreadable"


def test_65_clean_ancestors_that_never_reach_init_are_unreadable():
    assert check(ancestor_chain(65)) == "unreadable"


def test_an_unreadable_init_ends_the_walk_without_a_refusal():
    # No pid 1 entry: the walk reads init as `missing`, which is an unreadable
    # init, and still ends the walk without a refusal.
    specs = ancestor_chain(2)
    assert check(specs, missing=None) is None


def test_an_own_uid_init_with_an_unreadable_path_is_unreadable():
    # This user's init that hides its path may be an agent launcher (a
    # container whose init runs as this user), so it is refused like any
    # other own-uid ancestor.
    specs = {INIT: (None, 0, MY_UID)}
    assert check(specs, start_pid=INIT) == "unreadable"


def test_another_users_init_with_an_unreadable_path_ends_the_walk():
    # On a Linux host init is owned by root and a user cannot read its
    # executable link, so an unreadable init of another user ends the walk
    # without a refusal.
    specs = {INIT: (None, 0, OTHER_UID)}
    assert check(specs, start_pid=INIT) is None


def test_a_foreign_process_with_an_unreadable_path_is_skipped():
    specs = ancestor_chain(2)
    specs[SELF + 1] = (None, SELF + 2, OTHER_UID)
    assert check(specs) is None


def test_an_own_process_with_an_unreadable_path_is_unreadable():
    specs = ancestor_chain(2)
    specs[SELF + 1] = (None, SELF + 2, MY_UID)
    assert check(specs) == "unreadable"


def test_a_wholly_unreadable_ancestor_is_unreadable():
    # An empty table: the depth-1 process answers nothing at all, which the
    # walk must read as unreadable, not as an init it may skip.
    assert check({}, missing=None, start_pid=SELF + 1) == "unreadable"


@pytest.mark.parametrize(
    ("path", "extra", "expected"),
    [
        ("/usr/local/bin/claude", (), True),
        ("claude", (), True),
        ("/a/claude/versions/2.1.5", (), True),
        ("/a/opencode/tools/run", (), True),
        ("/usr/bin/cclaude", (), False),
        ("/opt/Claude/x", (), False),
        ("/bin/sh", (), False),
        ("/opt/custom-agent", ("/opt/custom-agent",), True),
        ("/opt/custom-agent", (), False),
    ],
)
def test_is_agent_path(path, extra, expected):
    from keysteward import session

    assert session.is_agent_path(path, extra) is expected


def test_a_versioned_agent_binary_at_depth_3_refuses_by_name():
    specs = ancestor_chain(4, agent_at=3, ends_at_init=True)
    specs[SELF + 3] = (VERSIONED_AGENT, SELF + 4, MY_UID)
    assert check(specs) == "agent-ancestor"


def test_extra_programs_add_an_agent_path_the_builtins_do_not_know():
    specs = ancestor_chain(1, ends_at_init=True)
    specs[INIT] = ("/opt/custom-agent", 0, MY_UID)
    assert check(specs) is None
    assert check(specs, extra_programs=("/opt/custom-agent",)) == "agent-ancestor"


def test_a_parent_of_zero_below_init_is_unreadable():
    # A process other than pid 1 whose parent pid is 0 has its parent outside
    # what this process's kernel shows, so the chain cannot be read to the end.
    specs = {
        SELF + 1: (CLEAN, SELF + 2, MY_UID),
        SELF + 2: (CLEAN, 0, MY_UID),
    }
    assert check(specs, start_pid=SELF + 1) == "unreadable"


def test_init_with_a_parent_of_zero_still_ends_the_walk():
    specs = {INIT: (CLEAN, 0, MY_UID)}
    assert check(specs, start_pid=INIT) is None


def test_the_refusal_text_is_the_reason_line():
    from keysteward import session

    with pytest.raises(session.SessionRefusal) as exc:
        session.check_ancestry(
            reader=reader_for(ancestor_chain(1, agent_at=1)),
            start_pid=SELF + 1,
            uid=MY_UID,
        )
    assert str(exc.value) == "why=agent-ancestor"


def test_the_refusal_is_a_broker_error():
    from keysteward import session

    assert issubclass(session.SessionRefusal, session.BrokerError)
