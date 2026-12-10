"""Guard against a daemon left running by an earlier test.

A daemon that one test leaves running makes a later test's own start refuse,
because it sees an already-running broker daemon and bails out.
"""

import contextlib
import os
import resource
import signal
import subprocess
import sys
import tempfile
import time
import uuid
import zlib
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Set, Tuple

import pytest

from keysteward.cli import runs_daemon

SESSION_ENV = "PYTEST_DAEMON_GUARD_SESSION"
# Always a fresh token: one inherited from a parent process must never match.
os.environ[SESSION_ENV] = uuid.uuid4().hex

# Linux hides a non-dumpable daemon's environment, so the session token also rides
# in a soft resource limit that children inherit and /proc/<pid>/limits shows.
MARK_ENTRY = "PYTEST_DAEMON_GUARD_MARK"
MARK_LABEL = "Max msgqueue size"
# The default limit is 819200; every mark lies below it, so a default never matches.
MARK_BASE = 4096
MARK_SPAN = 800000


def session_mark(token: str) -> int:
    """The soft message-queue limit that stands for *token*."""
    return MARK_BASE + zlib.crc32(token.encode()) % MARK_SPAN


def mark_process(token: str) -> Optional[int]:
    """Give this process, and every child it starts, the mark of *token*.

    Returns the soft limit it replaced, or None where the host has no such limit
    or the hard limit leaves no room (the guard then falls back to the environment).
    """
    if not hasattr(resource, "RLIMIT_MSGQUEUE"):
        return None
    soft, hard = resource.getrlimit(resource.RLIMIT_MSGQUEUE)
    mark = session_mark(token)
    if hard != resource.RLIM_INFINITY and mark > hard:
        return None
    resource.setrlimit(resource.RLIMIT_MSGQUEUE, (mark, hard))
    return soft


@contextlib.contextmanager
def marked(token: str) -> Iterator[None]:
    """Mark this process and its children with *token* for the length of the block."""
    previous = mark_process(token)
    try:
        yield
    finally:
        if previous is not None:
            _soft, hard = resource.getrlimit(resource.RLIMIT_MSGQUEUE)
            resource.setrlimit(resource.RLIMIT_MSGQUEUE, (previous, hard))


def process_mark(pid: int) -> Optional[int]:
    """The soft message-queue limit of *pid* from ``/proc/<pid>/limits``, else None."""
    try:
        with open(f"/proc/{pid}/limits") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return None
    for line in lines:
        if line.startswith(MARK_LABEL):
            fields = line[len(MARK_LABEL) :].split()
            return int(fields[0]) if fields and fields[0].isdigit() else None
    return None


# Every process this session starts inherits the mark.
mark_process(os.environ[SESSION_ENV])


def daemon_pids(listing: str, own_pid: int) -> Dict[int, str]:
    """Parse ``ps -eo pid=,command=`` text into a {pid: command} mapping."""
    daemons: Dict[int, str] = {}
    for line in listing.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        pid_text, _, command = stripped.partition(" ")
        if not pid_text.isdigit():
            continue
        pid = int(pid_text)
        if pid == own_pid:
            continue
        command = command.strip()
        if runs_daemon(command):
            daemons[pid] = command
    return daemons


def leaked_daemons(
    before: Set[int],
    list_daemons: Callable[[], Dict[int, str]],
    *,
    wait: float,
    now: Callable[[], float],
    sleep: Callable[[float], None],
) -> Dict[int, str]:
    """Poll for new daemon pids until they exit or the wait deadline passes."""
    deadline = now() + wait
    while True:
        current = {pid: cmd for pid, cmd in list_daemons().items() if pid not in before}
        if not current:
            return {}
        if now() >= deadline:
            return current
        sleep(0.1)


def process_environment(pid: int) -> str:
    """Read the environment of *pid* and return it as a flat string.

    On a system with ``/proc/<pid>/environ`` the file is read as bytes,
    decoded with ``errors="replace"`` and NUL bytes replaced with a space;
    where the kernel hides the environment of a non-dumpable process, the
    inherited session mark is still reported as the ``PYTEST_DAEMON_GUARD_MARK``
    entry. Otherwise ``ps -Eww -o command= -p <pid>`` is used instead.
    Returns ``""`` on any OSError or non-zero exit.
    """
    if os.path.exists(f"/proc/{pid}/environ"):
        try:
            with open(f"/proc/{pid}/environ", "rb") as f:
                text = f.read().decode(errors="replace").replace("\0", " ")
        except OSError:
            text = ""
        mark = process_mark(pid)
        if mark is not None:
            text += f" {MARK_ENTRY}={mark}"
        return text
    result = subprocess.run(
        ["ps", "-Eww", "-o", "command=", "-p", str(pid)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return ""
    return result.stdout


def process_listing() -> str:
    """The ``ps`` listing of every process, each command line in full.

    Without a terminal ``ps`` cuts a line to the width in COLUMNS (80 on a hosted
    CI runner), and a daemon run from a long interpreter path loses its
    ``-m`` module name, so the shape match below never sees it. Repeating
    ``-w`` lifts the cut on Linux and macOS alike; it comes after the other
    options so the operator-daemon shim that keys on the first word still works.
    """
    result = subprocess.run(
        ["ps", "-eo", "pid=,command=", "-ww"],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout


def current_daemons() -> Dict[int, str]:
    """Return the daemon processes currently visible in the process listing."""
    return daemon_pids(process_listing(), os.getpid())


def _has_session_entry(env_text: str, token: str) -> bool:
    """Return True when *env_text* holds the exact session entry
    ``SESSION_ENV=*token*``, or the exact mark entry that stands for *token*,
    as one of its whitespace-separated entries."""
    if not token:
        return False
    entries = env_text.split()
    return (
        f"{SESSION_ENV}={token}" in entries
        or f"{MARK_ENTRY}={session_mark(token)}" in entries
    )


def kill_group(pid: int) -> None:
    """SIGKILL the whole process group of *pid*; a daemon made its own group
    by ``start_new_session=True`` has ``pgid == pid``, so this reaches any
    helper it spawned. When the group is already gone, fall back to the single
    process, and swallow a second ``ProcessLookupError`` there too."""
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def reap_owned(
    leaked: Dict[int, str],
    token: str,
    read_env: Callable[[int], str],
    kill: Callable[[int], None],
) -> Tuple[Dict[int, str], Dict[int, str]]:
    """For each leaked pid: if *token* is non-empty and occurs in the process
    environment then call ``kill(pid)`` (a ``ProcessLookupError`` is swallowed)
    and put it in the *reaped* dict; otherwise do NOT call kill and put it in
    the *foreign* dict. Returns ``(reaped, foreign)``.
    """
    reaped: Dict[int, str] = {}
    foreign: Dict[int, str] = {}
    for pid, cmd in leaked.items():
        if token and _has_session_entry(read_env(pid), token):
            try:
                kill(pid)
            except ProcessLookupError:
                pass
            reaped[pid] = cmd
        else:
            foreign[pid] = cmd
    return reaped, foreign


@pytest.fixture(autouse=True)
def no_leaked_daemon() -> Iterator[None]:
    """Fail the test that leaves a broker daemon running and reap only daemons proven to
    belong to this session via the session token; a foreign daemon is reported and NEVER
    killed, because a developer's real broker may start while the tests run; the
    machine-wide start check is untouched."""
    before = set(current_daemons())
    yield
    leaked = leaked_daemons(
        before, current_daemons, wait=10.0, now=time.monotonic, sleep=time.sleep
    )
    reaped, foreign = reap_owned(
        leaked,
        os.environ.get(SESSION_ENV, ""),
        process_environment,
        kill_group,
    )
    if reaped or foreign:
        parts = []
        for pid, cmd in sorted(reaped.items()):
            parts.append(f"reaped: pid={pid} command={cmd!r}")
        for pid, cmd in sorted(foreign.items()):
            parts.append(
                f"left running, not started by this session: pid={pid} command={cmd!r}"
            )
        pytest.fail("this test left a broker daemon running: " + "; ".join(parts))


def _owner_alive(pid: int) -> bool:
    """True while *pid* still exists; a process we may not signal is alive."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    return True


def watch_owner(
    owner_pid: int,
    token: str,
    *,
    poll: float = 0.5,
    alive: Callable[[int], bool] = _owner_alive,
    list_daemons: Callable[[], Dict[int, str]] = current_daemons,
    read_env: Callable[[int], str] = process_environment,
    kill: Callable[[int], None] = kill_group,
    sleep: Callable[[float], None] = time.sleep,
) -> Dict[int, str]:
    """Wait until the owner process is gone, then reap the daemons it started.

    This runs in a detached helper process, so it survives a pytest that is
    killed outright: the loop only polls the owner, and when the owner is gone
    it lists the daemons, kills those carrying the session token and returns
    the reaped mapping. A daemon without the token is never touched.
    """
    while alive(owner_pid):
        sleep(poll)
    leaked = list_daemons()
    reaped, _foreign = reap_owned(leaked, token, read_env, kill)
    return reaped


def start_watcher(owner_pid: int, token: str) -> subprocess.Popen:
    """Start the detached watcher process for *owner_pid* and return it.

    The watcher is its own session leader with every stream detached, so it
    outlives a pytest that is killed. Its command line must not name the broker
    daemon module, or the guard would list the watcher itself as a daemon.
    """
    return subprocess.Popen(
        [sys.executable, "-I", __file__, "--watch", str(owner_pid), token],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )


def process_paths(pid: int) -> List[str]:
    """The process's cwd and open file paths, from ``lsof -p <pid> -Fn``.

    Returns the paths of the lines that start with ``n`` and name an absolute
    path; an empty list when lsof is missing or fails.
    """
    try:
        result = subprocess.run(
            ["lsof", "-p", str(pid), "-Fn"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return []
    if result.returncode != 0:
        return []
    return [
        line[1:]
        for line in result.stdout.splitlines()
        if line.startswith("n") and line[1:].startswith("/")
    ]


# A daemon holding the operator's real log is never claimed, even if it also
# holds a file under a temp root.
# Both the old and the project-named log file count: a broker may run on either.
OPERATOR_LOG_SUFFIXES = (
    "/Library/Logs/key-broker.log",
    "/Library/Logs/keysteward.log",
)


def temp_roots() -> Set[str]:
    """The realpaths of the temp folders a test session writes into."""
    return {os.path.realpath("/tmp"), os.path.realpath(tempfile.gettempdir())}


def owned_by_session(
    pid: int,
    token: str,
    read_env: Callable[[int], str],
    read_paths: Callable[[int], Iterable[str]],
    roots: Iterable[str],
) -> bool:
    """True when the process belongs to this test session.

    Either its environment carries the session token, or one of its open files
    or its cwd lies under a temp root. The operator's real daemon, whose files
    live under a home Library/Logs folder and which has no token, is never
    claimed; likewise, a daemon holding the real log is never claimed even if
    it also holds a file under a temp root.
    """
    # The session token is a fresh uuid generated when this guard module is
    # imported and is exported only to this pytest process and its
    # descendants, so a daemon that carries it was started by this session and
    # is ours to reap even if it also holds the real log; the operator's own
    # daemon can never carry it.
    if _has_session_entry(read_env(pid), token):
        return True
    paths = list(read_paths(pid))
    if any(path.endswith(OPERATOR_LOG_SUFFIXES) for path in paths):
        return False
    return any(
        path == root or path.startswith(root + "/") for path in paths for root in roots
    )


def session_leftovers(
    before: Set[int],
    list_daemons: Callable[[], Dict[int, str]],
    owns: Callable[[int], bool],
    kill: Callable[[int], None],
    *,
    wait: float,
    now: Callable[[], float],
    sleep: Callable[[float], None],
) -> Dict[int, str]:
    """Poll for new daemons and kill those this session owns; return them.

    A leftover that ``owns`` does not claim is ignored and never killed.
    """
    leftover = leaked_daemons(before, list_daemons, wait=wait, now=now, sleep=sleep)
    killed: Dict[int, str] = {}
    for pid, cmd in leftover.items():
        if owns(pid):
            try:
                kill(pid)
            except ProcessLookupError:
                pass
            killed[pid] = cmd
    return killed


@pytest.fixture(scope="session", autouse=True)
def no_daemon_outlives_session() -> Iterator[None]:
    """The session-level backstop for a pytest killed while a daemon runs.

    A detached watcher follows the pytest process: when pytest dies for any
    reason, the watcher reaps the daemons carrying this session's token. At a
    clean teardown the watcher is stopped first and any leftover the session
    owns is killed and named.
    """
    before = set(current_daemons())
    watcher = start_watcher(os.getpid(), os.environ[SESSION_ENV])
    yield
    try:
        watcher.terminate()
        try:
            watcher.wait(timeout=5)
        except subprocess.TimeoutExpired:
            watcher.kill()
            watcher.wait()
    finally:
        token = os.environ.get(SESSION_ENV, "")
        killed = session_leftovers(
            before,
            current_daemons,
            lambda pid: owned_by_session(
                pid, token, process_environment, process_paths, temp_roots()
            ),
            kill_group,
            wait=10.0,
            now=time.monotonic,
            sleep=time.sleep,
        )
    if killed:
        parts = []
        for pid, cmd in sorted(killed.items()):
            parts.append(f"pid={pid} command={cmd!r} (killed)")
        pytest.fail("daemons outlived the session: " + "; ".join(parts))


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--watch":
        watch_owner(int(sys.argv[2]), sys.argv[3])
        sys.exit(0)
    sys.exit(2)
