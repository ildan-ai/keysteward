"""`keysteward launcher install | check`: the two operator commands for the Linux launcher.

`install` is run by the operator at install time and never by the broker. `check`
runs the whole Linux chain on this machine, reads no key, starts no broker, and names
the first step that fails. It is the user's own copy of test 16's walk.
"""

from __future__ import annotations

import os
import select
import struct
import subprocess
import sys
from typing import Dict, List, Optional, Tuple

from keysteward import harden
from keysteward.errors import BrokerError
from keysteward.peer import launch
from keysteward.peer.base import PeerVerifier
from keysteward.peer.linux import (
    SO_PEERCRED_LINUX,
    SO_PEERPIDFD_LINUX,
    SOL_SOCKET_LINUX,
    LinuxInspector,
)

SELFCHECK_WAIT_SECONDS = 10
# Older kernels read at most 127 bytes of a script's first line.
SHEBANG_LIMIT = 127
UMASK_HINT = (
    " (a default umask of 0002 makes group-writable folders; "
    "run the install under umask 022)"
)


def _say(text: str, *, err: bool = False) -> None:
    print(text, file=sys.stderr if err else sys.stdout, flush=True)


def stable_link(home: Optional[str] = None) -> str:
    base = os.path.expanduser("~") if home is None else home
    return os.path.join(base, ".local", "bin", launch.LAUNCHER_FILE)


def _place_link(path: str, target: str) -> None:
    """Points `path` at `target`, atomically, by making the link beside it first."""
    temporary = f"{path}.new"
    try:
        os.unlink(temporary)
    except FileNotFoundError:
        pass
    os.symlink(target, temporary)
    os.replace(temporary, path)


def _is_own_link(path: str) -> bool:
    """Whether `path` is a link this command made: one to a launcher file."""
    if not os.path.islink(path):
        return False
    target = os.readlink(path)
    return (
        os.path.basename(target) == launch.LAUNCHER_FILE
        and os.path.basename(os.path.dirname(target)) == launch.NATIVE_FOLDER
    )


def install(
    python: Optional[str] = None,
    folder: Optional[str] = None,
    home: Optional[str] = None,
) -> int:
    os.umask(0o022)
    where = launch.native_folder() if folder is None else folder
    launcher = os.path.join(where, launch.LAUNCHER_FILE)
    if not os.path.isfile(launcher):
        _say(f"launcher install: {launch.WHEEL_HINT}", err=True)
        return 1
    # Not resolved: a venv interpreter reached through its own link keeps its venv.
    target = os.path.abspath(python or sys.executable)
    if not os.path.exists(target):
        _say(f"launcher install: {target} does not exist", err=True)
        return 1
    stable = stable_link(home)
    if os.path.lexists(stable) and not _is_own_link(stable):
        _say(
            f"launcher install: {stable} exists and is not a link to a launcher; "
            "it was left alone",
            err=True,
        )
        return 1
    os.chmod(launcher, 0o755)
    _place_link(os.path.join(where, launch.INTERPRETER_LINK), target)
    os.makedirs(os.path.dirname(stable), exist_ok=True)
    _place_link(stable, os.path.realpath(launcher))
    _say(f"launcher: {os.path.realpath(launcher)}")
    _say(f"interpreter: {target}")
    _say(f"first line for a tool: #!{stable}")
    if len(stable) + 2 > SHEBANG_LIMIT:
        _say("warning: that first line is longer than some kernels read", err=True)
    return check(where, home)


class _StandInConnection:
    """A connection whose far end is a process the check started."""

    def __init__(self, pid: int, uid: int) -> None:
        self._credentials = struct.pack("=iII", pid, uid, 0)
        self._pid = pid

    def getsockopt(self, level: int, option: int, size: int = 0) -> "bytes | int":
        if (level, option) == (SOL_SOCKET_LINUX, SO_PEERCRED_LINUX):
            return self._credentials
        if (level, option) == (SOL_SOCKET_LINUX, SO_PEERPIDFD_LINUX):
            open_pidfd = getattr(os, "pidfd_open", None)
            if open_pidfd is None:
                raise OSError("pidfd_open is not available on this kernel")
            return int(open_pidfd(self._pid))
        raise OSError("not offered by the stand-in")


def _start_selfcheck(
    folder: str,
) -> Tuple[Optional["subprocess.Popen[bytes]"], int, str]:
    """Runs the launcher on the packaged script; (process, its child's pid, failure)."""
    launcher = os.path.join(folder, launch.LAUNCHER_FILE)
    script = os.path.join(folder, launch.SELFCHECK_FILE)
    environment = {
        name: value
        for name, value in os.environ.items()
        if not launch.launcher_refuses(name)
    }
    try:
        process = subprocess.Popen(
            [launcher, script],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
        )
    except OSError as exc:
        return None, 0, f"the launcher cannot be executed: {exc.strerror}"
    assert process.stdout is not None
    ready, _, _ = select.select([process.stdout], [], [], SELFCHECK_WAIT_SECONDS)
    line = process.stdout.readline().decode(errors="replace").split() if ready else []
    if len(line) == 2 and line[0] == "ready" and line[1].isdigit():
        return process, int(line[1]), ""
    process.kill()
    assert process.stderr is not None
    detail = process.stderr.read().decode(errors="replace").strip()
    process.wait()
    return None, 0, detail or "the launcher did not run the packaged script"


def _verify_selfcheck(pin: launch.LauncherPin, folder: str, pid: int) -> str:
    """Runs the broker's own inspector and verifier on the launcher's tool; a failure's text."""
    script = os.path.realpath(os.path.join(folder, launch.SELFCHECK_FILE))
    uid = os.getuid()
    verifier = PeerVerifier(LinuxInspector(pin=pin), {"selfcheck": script}, uid)
    verdict = verifier.verify(_StandInConnection(pid, uid))  # type: ignore[arg-type]
    if verdict.tool == "selfcheck":
        return ""
    return f"the broker's walk refused the launcher's tool (why={verdict.why})"


def check(folder: Optional[str] = None, home: Optional[str] = None) -> int:
    """Exit 0 when every step passes; otherwise 1, naming the first that failed."""
    where = launch.native_folder() if folder is None else folder
    try:
        harden.refuse_weak_ptrace_scope()
    except BrokerError as exc:
        _say(f"FAIL yama: {exc}", err=True)
        return 1
    _say(f"ok   yama ptrace_scope: {yama_level()}")
    try:
        pin = launch.load_pin(os.getuid(), where)
    except launch.LauncherError as exc:
        hint = UMASK_HINT if exc.step == "launcher folders" else ""
        _say(f"FAIL {exc.step}: {exc}{hint}", err=True)
        return 1
    _say(f"ok   launcher {pin.path} sha256 {pin.digest}")
    _say(f"ok   interpreter {pin.interpreter_path}")
    stable = stable_link(home)
    if os.path.lexists(stable):
        try:
            same = launch.file_id(stable) == pin.launcher
        except OSError:
            same = False
        if not same:
            _say(
                f"FAIL stable link: {stable} is not the launcher; a copy never "
                "matches, so make it a link to the launcher file",
                err=True,
            )
            return 1
        _say(f"ok   stable link {stable}")
    process, pid, failure = _start_selfcheck(where)
    if process is None:
        _say(f"FAIL execve of the launcher: {failure}", err=True)
        return 1
    try:
        failure = _verify_selfcheck(pin, where, pid)
    finally:
        process.kill()
        process.wait()
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                stream.close()
    if failure:
        _say(f"FAIL the broker's inspector and verifier: {failure}", err=True)
        return 1
    _say("ok   the launcher ran the packaged script and the broker's walk matched it")
    return 0


def yama_level() -> str:
    try:
        with open(harden.YAMA_PTRACE_SCOPE) as fh:
            return fh.read().strip()
    except OSError:
        return "unreadable"


def _first_line_status(path: str, pin: launch.LauncherPin) -> str:
    try:
        with open(path, "rb") as fh:
            head = fh.read(256)
    except OSError:
        return "cannot be read"
    if head.startswith(launch.ELF_MAGIC):
        return "native executable, counted only when started through the launcher"
    if head.startswith(b"#!"):
        words = head[2:].split(b"\n", 1)[0].split()
        try:
            names = bool(words) and launch.file_id(words[0].decode()) == pin.launcher
        except (OSError, UnicodeDecodeError):
            names = False
        if names and len(words) > 1:
            # The kernel puts that argument before the script path, which the
            # launcher takes as its first argument.
            return (
                "first line has an argument after the launcher, which it does not take"
            )
        if names:
            return "first line names the launcher"
        return "first line does not name the launcher"
    return "not a launcher script and not a native executable"


def start_lines(sanctioned: Dict[str, str], folder: Optional[str] = None) -> List[str]:
    """What `start` prints before the approval about the launcher (Linux only)."""
    try:
        pin = launch.load_pin(os.getuid(), folder)
    except launch.LauncherError as exc:
        return [f"launcher: none ({exc}); this broker will serve nobody"]
    lines = [f"launcher: {pin.path} sha256 {pin.digest}"]
    for name, path in sorted(sanctioned.items()):
        lines.append(f"  {name}: {_first_line_status(path, pin)}")
    return lines


def status_line(folder: Optional[str] = None) -> str:
    """One line for `status` (Linux only): the launcher, the Yama level, serving or why not."""
    level = yama_level()
    try:
        pin = launch.load_pin(os.getuid(), folder)
    except launch.LauncherError as exc:
        return f"launcher: none ({exc}); ptrace_scope {level}; Linux layer: none"
    return f"launcher: {pin.path} sha256 {pin.digest}; ptrace_scope {level}; Linux layer: serving"


def run(args: List[str]) -> int:
    """`keysteward launcher ...`"""
    usage = "usage: keysteward launcher {install [--python PATH] | check}"
    if args == ["check"]:
        return check()
    if args and args[0] == "install":
        rest = args[1:]
        if rest == []:
            return install()
        if len(rest) == 2 and rest[0] == "--python":
            return install(python=rest[1])
    _say(usage, err=True)
    return 2
