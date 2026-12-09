"""Real-process and fake-proc-tree checks for the session ancestry reader."""

import os
import shlex
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

REAL_SESSION_CHECKS = True

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="session checks are POSIX only"
)

SRC = str(Path(__file__).resolve().parents[1] / "src")

# The 64-byte PROC_PIDT_SHORTBSDINFO layout: pid, ppid, pgid, status,
# comm (4 words), flags, uid, gid, ruid, rgid, svuid, svgid, rfu.
BSDINFO_WORDS = 16
PPID_WORD = 1
UID_WORD = 9


def child_script() -> str:
    """Script a child runs: check its own parent chain, truncated above it."""
    return (
        "import os\n"
        "from dataclasses import replace\n"
        "from keysteward import session\n"
        "me = os.getppid()\n"
        "def reader(pid):\n"
        "    facts = session.read_process(pid)\n"
        "    if facts is None or pid == me:\n"
        "        return None if facts is None else replace(facts, ppid=1)\n"
        "    return facts\n"
        "try:\n"
        "    session.check_ancestry(reader=reader, start_pid=me, uid=os.getuid())\n"
        "    print('ok')\n"
        "except session.SessionRefusal as exc:\n"
        "    print(exc)\n"
    )


def copyable_shell() -> str:
    """A shell whose copy keeps its own path once running.

    macOS ships `sh` as a stub that re-executes /bin/bash, so a copy of it is
    reported under /bin/bash and never under the copy's name; bash itself
    stays where it was copied to.
    """
    if sys.platform == "darwin":
        return "/bin/bash"
    return shutil.which("sh") or "/bin/sh"


def run_in_copied_shell(tmp_path, name, script):
    """Copy a shell as `name`, run `script` as its child, return (copy, result)."""
    copy = tmp_path / name
    shutil.copy(copyable_shell(), copy)
    copy.chmod(0o755)
    probe = subprocess.run(
        [str(copy), "-c", "true; true"], capture_output=True, timeout=30
    )
    if probe.returncode != 0:
        pytest.skip(f"the copied shell {name} cannot execute here")
    env = dict(
        os.environ,
        PYTHONPATH=SRC + os.pathsep + os.environ.get("PYTHONPATH", ""),
    )
    command = f"{shlex.quote(sys.executable)} -c {shlex.quote(script)}; true"
    done = subprocess.run(
        [str(copy), "-c", command], capture_output=True, text=True, timeout=60, env=env
    )
    return copy, done


def run_shell_check(tmp_path, name):
    """Copy a shell as `name`, run the check inside it, return the result."""
    return run_in_copied_shell(tmp_path, name, child_script())[1]


def parent_path_script() -> str:
    """Script a child runs: print the path the kernel reports for its parent."""
    return (
        "import os\n"
        "from keysteward import session\n"
        "facts = session.read_process(os.getppid())\n"
        "print(facts.path if facts else None)\n"
    )


def test_a_copied_shell_is_reported_under_its_own_path(tmp_path):
    """The agent-name tests below need the kernel to name the copy, not another file."""
    copy, done = run_in_copied_shell(tmp_path, "claude", parent_path_script())
    assert done.stdout.strip() == os.path.realpath(copy), (done.stdout, done.stderr)


def test_a_copied_shell_named_claude_is_reported_as_agent_ancestor(tmp_path):
    done = run_shell_check(tmp_path, "claude")
    assert "why=agent-ancestor" in done.stdout


def test_a_copied_shell_named_plainsh_prints_ok(tmp_path):
    done = run_shell_check(tmp_path, "plainsh")
    assert done.stdout.strip().endswith("ok")


def test_read_process_reports_this_process():
    from keysteward import session

    facts = session.read_process(os.getpid())
    assert facts is not None
    assert facts.ppid == os.getppid()
    assert facts.uid == os.getuid()
    assert facts.tty == 0 or facts.path


def test_read_process_sees_a_live_child(tmp_path):
    from keysteward import session

    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        stdout=subprocess.DEVNULL,
    )
    try:
        facts = session.read_process(child.pid)
        assert facts is not None
        assert facts.ppid == os.getpid()
        assert facts.path == os.path.realpath(sys.executable)
    finally:
        child.kill()
        child.wait()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux /proc only")
def test_the_linux_walk_follows_a_real_child_chain(tmp_path):
    done = run_shell_check(tmp_path, "claude")
    assert "why=agent-ancestor" in done.stdout


def test_parse_short_bsdinfo_reads_ppid_and_uid():
    from keysteward import session

    words = [0] * BSDINFO_WORDS
    words[0] = 4242
    words[PPID_WORD] = 77
    words[UID_WORD] = 501
    buf = struct.pack("=" + "I" * BSDINFO_WORDS, *words)
    ppid, uid = session.parse_short_bsdinfo(buf)
    assert (ppid, uid) == (77, 501)


def test_parse_short_bsdinfo_rejects_a_wrong_size():
    from keysteward import session

    with pytest.raises(ValueError):
        session.parse_short_bsdinfo(b"\0" * 63)
    with pytest.raises(ValueError):
        session.parse_short_bsdinfo(b"\0" * 65)


def stat_file(pid: int, ppid: int, tty: int) -> str:
    return f"{pid} (a b (c)) S {ppid} 5 6 {tty} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"


def make_proc(tmp_path, pid, ppid, tty=0, exe=None):
    tree = tmp_path / "proc" / str(pid)
    tree.mkdir(parents=True)
    if exe is not None:
        os.symlink(exe, tree / "exe")
    (tree / "stat").write_text(stat_file(pid, ppid, tty))
    return tree.parent


def linux_reader(tree, owner_of=None):
    from keysteward import session

    def read(pid):
        kwargs = {"owner_of": owner_of} if owner_of else {}
        return session.read_linux(pid, proc_root=str(tree), **kwargs)

    return read


def test_read_linux_strips_deleted_and_takes_the_last_paren(tmp_path):
    from keysteward import session

    tree = make_proc(tmp_path, 9, 4, tty=999, exe="/usr/bin/env (deleted)")
    # make_proc returns the proc folder itself, not the tmp root.
    facts = session.read_linux(9, proc_root=str(tree))
    assert facts.path == "/usr/bin/env"
    assert facts.ppid == 4
    assert facts.tty == 999


def test_read_linux_takes_the_owner_from_owner_of(tmp_path):
    from keysteward import session

    make_proc(tmp_path, 9, 4)
    facts = session.read_linux(
        9, proc_root=str(tmp_path / "proc"), owner_of=lambda path: 12345
    )
    assert facts.uid == 12345


def test_read_linux_returns_none_without_a_stat_file(tmp_path):
    from keysteward import session

    (tmp_path / "proc" / "9").mkdir(parents=True)
    assert session.read_linux(9, proc_root=str(tmp_path / "proc")) is None


def test_check_ancestry_refuses_a_claude_ancestor_it_owns(tmp_path):
    from keysteward import session

    make_proc(tmp_path, 4, 0, exe="/opt/tools/claude/versions/1.0")
    make_proc(tmp_path, 5, 4, exe="/bin/sh")
    with pytest.raises(session.SessionRefusal) as exc:
        session.check_ancestry(
            reader=linux_reader(tmp_path / "proc"),
            start_pid=5,
            uid=os.getuid(),
        )
    assert exc.value.why == "agent-ancestor"
    assert str(exc.value) == "why=agent-ancestor"


def test_check_ancestry_skips_a_foreign_unreadable_ancestor(tmp_path):
    from keysteward import session

    proc = tmp_path / "proc"
    make_proc(tmp_path, 4, 1)  # stat readable, exe link missing: path unreadable
    make_proc(tmp_path, 5, 4, exe="/bin/sh")

    def read(pid):
        return session.read_linux(pid, proc_root=str(proc), owner_of=lambda path: 12345)

    session.check_ancestry(reader=read, start_pid=5, uid=os.getuid())


def test_check_ancestry_calls_an_owned_unreadable_ancestor_unreadable(tmp_path):
    from keysteward import session

    proc = tmp_path / "proc"
    (proc / "4").mkdir(parents=True)
    make_proc(tmp_path, 5, 4)
    with pytest.raises(session.SessionRefusal) as exc:
        session.check_ancestry(
            reader=lambda pid: session.read_linux(pid, proc_root=str(proc)),
            start_pid=5,
            uid=os.getuid(),
        )
    assert exc.value.why == "unreadable"


def test_check_ancestry_refuses_unreadable_after_64_ancestors(tmp_path):
    from keysteward import session

    top, bottom = 70, 5
    for pid in range(bottom, top + 1):
        make_proc(tmp_path, pid, pid + 1 if pid < top else bottom, exe="/bin/sh")
    with pytest.raises(session.SessionRefusal) as exc:
        session.check_ancestry(
            reader=linux_reader(tmp_path / "proc"), start_pid=bottom, uid=os.getuid()
        )
    assert exc.value.why == "unreadable"
