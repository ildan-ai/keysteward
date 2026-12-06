"""Guard against a daemon left running by an earlier test.

A daemon that one test leaves running makes a later test's own start refuse,
because it sees an already-running broker daemon and bails out.
"""

import os
import signal
import subprocess
import time
import uuid
from typing import Callable, Dict, Iterator, Set, Tuple

import pytest

from keysteward.cli import runs_daemon

SESSION_ENV = "PYTEST_DAEMON_GUARD_SESSION"
# Always a fresh token: one inherited from a parent process must never match.
os.environ[SESSION_ENV] = uuid.uuid4().hex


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
    decoded with ``errors="replace"`` and NUL bytes replaced with a space.
    Otherwise ``ps -Eww -o command= -p <pid>`` is used instead.
    Returns ``""`` on any OSError or non-zero exit.
    """
    if os.path.exists(f"/proc/{pid}/environ"):
        try:
            with open(f"/proc/{pid}/environ", "rb") as f:
                raw = f.read()
            return raw.decode(errors="replace").replace("\0", " ")
        except OSError:
            return ""
    result = subprocess.run(
        ["ps", "-Eww", "-o", "command=", "-p", str(pid)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return ""
    return result.stdout


def _has_session_entry(env_text: str, token: str) -> bool:
    """Return True only if *env_text* contains the exact entry
    ``SESSION_ENV=*token*`` as one of its whitespace-separated entries."""
    if not token:
        return False
    return f"{SESSION_ENV}={token}" in env_text.split()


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
        lambda pid: os.kill(pid, signal.SIGKILL),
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


def current_daemons() -> Dict[int, str]:
    """Return the daemon processes currently visible in the process listing."""
    result = subprocess.run(
        ["ps", "-eo", "pid=,command="],
        capture_output=True,
        text=True,
        check=False,
    )
    return daemon_pids(result.stdout, os.getpid())
