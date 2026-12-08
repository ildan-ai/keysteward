"""Session checks: the ancestor walk and the terminal rule, from kernel facts.

`start`, `stop` and the daemon run these beside the agent environment markers,
so a tool running inside an agent process is refused even when the markers are
unset. The refusal names one reason from a closed list, so the message stays a
single line that carries no path and no process name.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import struct
import sys
from dataclasses import dataclass
from typing import Callable, Optional, Tuple

from keysteward.errors import BrokerError

# The agent programs every install knows; a config may only add to this list.
BUILTIN_AGENT_PROGRAMS = ("claude", "opencode")
# The walk counts at most this many ancestors, so a pid cycle or a chain that
# never reaches init ends in a refusal instead of spinning.
MAX_ANCESTORS = 64

AGENT_REFUSAL = "agent-ancestor"
UNREADABLE = "unreadable"
NO_TERMINAL = "no-terminal"


class SessionRefusal(BrokerError):
    """A session check refused; `str(exc)` is the `why=<reason>` line."""

    def __init__(self, why: str) -> None:
        self.why = why
        super().__init__(f"why={why}")


@dataclass(frozen=True)
class ProcFacts:
    """What a reader answers for one process; `tty` 0 means no terminal."""

    path: Optional[str]
    ppid: int
    uid: int
    tty: int


Reader = Callable[[int], Optional[ProcFacts]]


def is_agent_path(path: str, extra_programs: "Tuple[str, ...]" = ()) -> bool:
    """Whether a path names an agent program, or lives inside one's folder.

    The match is by whole path component, never by substring: `claude-helper`,
    `claudex` and `.claude` are other programs. Every component is tested, not
    just the basename, because the real Claude Code binary resolves to
    `.../claude/versions/<version>`, so its basename is a version number and
    only the folder it sits in names the agent.
    """
    if path in extra_programs:
        return True
    return any(part in BUILTIN_AGENT_PROGRAMS for part in path.split("/"))


# ------------------------------ the readers -------------------------------


def parse_short_bsdinfo(buf: bytes) -> Tuple[int, int]:
    """(ppid, uid) from the 64-byte macOS PROC_PIDT_SHORTBSDINFO struct.

    Sixteen host-order uint32 words: pid, ppid, pgid, status, comm (4 words),
    flags, uid, gid, ruid, rgid, svuid, svgid, rfu.
    """
    if len(buf) != 64:
        raise ValueError("PROC_PIDT_SHORTBSDINFO is 64 bytes")
    words = struct.unpack("=16I", buf)
    return words[1], words[9]


# Where a deleted executable is replaced, the kernel spells that in the link.
_DELETED_SUFFIX = " (deleted)"
# macOS sets this e_tdev value when a process holds no controlling terminal.
TTY_NONE_DARWIN = 0xFFFFFFFF


def read_linux(
    pid: int,
    proc_root: str = "/proc",
    owner_of: Optional[Callable[[str], int]] = None,
) -> Optional[ProcFacts]:
    """One process from /proc, or None when the kernel hides or misnames it.

    The stat fields are counted from the last `)`, because a command name may
    hold spaces and parentheses. The uid comes from the folder's owner, which
    the kernel keeps to the process's real user even for an unreadable process.
    """
    folder = os.path.join(proc_root, str(pid))
    try:
        uid = os.stat(folder).st_uid if owner_of is None else owner_of(folder)
        with open(os.path.join(folder, "stat"), errors="replace") as fh:
            fields = fh.read().rpartition(")")[2].split()
    except OSError:
        return None
    if len(fields) < 5:
        return None
    try:
        ppid, tty = int(fields[1]), int(fields[4])
    except ValueError:
        return None
    try:
        exe = os.readlink(os.path.join(folder, "exe"))
    except OSError:
        path: Optional[str] = None
    else:
        path = exe[: -len(_DELETED_SUFFIX)] if exe.endswith(_DELETED_SUFFIX) else exe
    return ProcFacts(path=path, ppid=ppid, uid=uid, tty=tty)


_LIBPROC: Optional[ctypes.CDLL] = None
_LIBPROC_DONE = False


def _libproc() -> Optional[ctypes.CDLL]:
    """libproc, loaded once; None when this host has none.

    The name comes from `ctypes.util.find_library`, which asks the system's
    loader paths and never honours a library name planted in the environment,
    so a caller cannot swap this for its own file.
    """
    global _LIBPROC, _LIBPROC_DONE
    if not _LIBPROC_DONE:
        _LIBPROC_DONE = True
        name = ctypes.util.find_library("proc")
        if name:
            try:
                _LIBPROC = ctypes.CDLL(name, use_errno=True)
            except OSError:
                _LIBPROC = None
    return _LIBPROC


# proc_pidinfo flavors, from the kernel headers.
PROC_PIDTBSDINFO = 3
PROC_PIDT_SHORTBSDINFO = 13


class _BsdInfo(ctypes.Structure):
    """struct proc_bsdinfo (flavor 3); only the terminal device is read here."""

    _fields_ = [
        ("flags", ctypes.c_uint32),
        ("status", ctypes.c_uint32),
        ("xstatus", ctypes.c_uint32),
        ("pid", ctypes.c_uint32),
        ("ppid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("gid", ctypes.c_uint32),
        ("ruid", ctypes.c_uint32),
        ("rgid", ctypes.c_uint32),
        ("svuid", ctypes.c_uint32),
        ("svgid", ctypes.c_uint32),
        ("rfu1", ctypes.c_uint32),
        ("comm", ctypes.c_char * 16),
        ("name", ctypes.c_char * 32),
        ("nfiles", ctypes.c_uint32),
        ("pgid", ctypes.c_uint32),
        ("pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32),
        ("nice", ctypes.c_int32),
        ("start_sec", ctypes.c_uint64),
        ("start_usec", ctypes.c_uint64),
    ]


def read_darwin(pid: int) -> Optional[ProcFacts]:
    """One process from the macOS kernel, or None when it answers for nothing.

    ppid and uid come from the SHORTBSDINFO flavor, which answers for
    root-owned processes such as /usr/bin/login where the older flavor 3
    reports nothing; the terminal device is read with flavor 3, and a failed
    read is tty 0, never a guessed one.
    """
    libproc = _libproc()
    if libproc is None:
        return None
    libproc.proc_pidinfo.argtypes = (
        ctypes.c_int,
        ctypes.c_uint,
        ctypes.c_ulonglong,
        ctypes.c_void_p,
        ctypes.c_int,
    )
    libproc.proc_pidinfo.restype = ctypes.c_int
    libproc.proc_pidpath.argtypes = (
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint,
    )
    libproc.proc_pidpath.restype = ctypes.c_int
    short = ctypes.create_string_buffer(64)
    if libproc.proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, short, 64) != 64:
        return None
    try:
        ppid, uid = parse_short_bsdinfo(short.raw)
    except ValueError:
        return None
    path: Optional[str] = None
    name = ctypes.create_string_buffer(4096)
    length = libproc.proc_pidpath(pid, name, 4096)
    if length > 0:
        path = os.path.realpath(name.value.decode(errors="replace"))
    tty = 0
    bsd = _BsdInfo()
    size = ctypes.sizeof(bsd)
    if libproc.proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, ctypes.byref(bsd), size) == size:
        tty = 0 if bsd.e_tdev in (0, TTY_NONE_DARWIN) else bsd.e_tdev
    return ProcFacts(path=path, ppid=ppid, uid=uid, tty=tty)


def read_process(pid: int) -> Optional[ProcFacts]:
    """The platform's reader; the one the walk uses when none is handed in."""
    if sys.platform == "darwin":
        return read_darwin(pid)
    return read_linux(pid)


# ------------------------------- the checks -------------------------------


def check_ancestry(
    extra_programs: "Tuple[str, ...]" = (),
    *,
    reader: Optional[Reader] = None,
    start_pid: Optional[int] = None,
    uid: Optional[int] = None,
) -> None:
    """Walk the parent chain and refuse when an ancestor is an agent program.

    Depth 1 is `start_pid` (the caller's own parent). A process the reader
    cannot read at all is unreadable. A process whose path cannot be read is
    unreadable when it is this user's and skipped when it belongs to someone
    else, whose parent is followed. Pid 1 is read on a best effort basis: init
    of another user is unreadable to this user on a Linux host, so an init
    whose path cannot be read ends the walk without a refusal, but an init of
    this user that hides its path may be an agent launcher and is refused. A
    process other than init whose parent pid is 0 or less has a parent the
    kernel does not show this process (a parent in another pid namespace), so
    the chain cannot be read to the end and that is refused too.
    """
    read = read_process if reader is None else reader
    own_uid = os.getuid() if uid is None else uid
    pid = os.getppid() if start_pid is None else start_pid
    seen: set[int] = set()
    for _ in range(MAX_ANCESTORS):
        # A pid seen twice is a cycle in the table; the walk cannot be trusted.
        if pid in seen:
            raise SessionRefusal(UNREADABLE)
        seen.add(pid)
        facts = read(pid)
        if pid == 1:
            # Best effort: init is the kernel's own and never an agent. Its
            # path may still be unreadable to this user on a Linux host, which
            # is fine; an own-user init that hides its path, though, may be an
            # agent launcher and is refused.
            if facts is None:
                return
            if facts.path is None:
                if facts.uid != own_uid:
                    return
                raise SessionRefusal(UNREADABLE)
            if is_agent_path(facts.path, extra_programs):
                raise SessionRefusal(AGENT_REFUSAL)
            return
        if facts is None:
            raise SessionRefusal(UNREADABLE)
        if facts.path is None:
            if facts.uid == own_uid:
                raise SessionRefusal(UNREADABLE)
        elif is_agent_path(facts.path, extra_programs):
            raise SessionRefusal(AGENT_REFUSAL)
        # A ppid of 0 or less on a non-init process means the parent lies
        # outside what the kernel shows this process (e.g. in another pid
        # namespace), so the chain cannot be read to its end.
        if facts.ppid <= 0:
            raise SessionRefusal(UNREADABLE)
        pid = facts.ppid
    # MAX_ANCESTORS steps and init was never reached: the chain is unreadable.
    raise SessionRefusal(UNREADABLE)


def _has_own_terminal(
    isatty: Optional[Callable[[int], bool]],
    open_tty: Optional[Callable[[], object]],
) -> bool:
    """Whether this process has a terminal: stdin is one and /dev/tty opens."""
    ask = os.isatty if isatty is None else isatty
    if not ask(0):
        return False
    opener: Callable[..., object] = open if open_tty is None else open_tty
    try:
        # With the default opener the controlling terminal is named; a stand-in
        # opener takes no argument. A stand-in of the wrong arity must read as
        # no terminal too, so TypeError is refused alongside OSError.
        handle = opener("/dev/tty") if open_tty is None else opener()
    except (OSError, TypeError):
        return False
    if open_tty is None and hasattr(handle, "close"):
        handle.close()
    return True


def check_terminal(
    *,
    isatty: Optional[Callable[[int], bool]] = None,
    open_tty: Optional[Callable[[], object]] = None,
) -> None:
    """Refuse no-terminal unless stdin is a terminal and /dev/tty opens."""
    if not _has_own_terminal(isatty, open_tty):
        raise SessionRefusal(NO_TERMINAL)


def check_daemon_terminal(
    *,
    reader: Optional[Reader] = None,
    isatty: Optional[Callable[[int], bool]] = None,
    open_tty: Optional[Callable[[], object]] = None,
    parent_pid: Optional[int] = None,
) -> None:
    """The daemon's terminal rule: its own terminal, or its launcher's.

    The daemon runs with stdin on /dev/null in a session of its own, so it has
    no terminal of its own unless the caller gave it one; passing is then judged
    by the launcher's controlling terminal, read from the kernel.
    """
    if _has_own_terminal(isatty, open_tty):
        return
    parent = os.getppid() if parent_pid is None else parent_pid
    if parent == 1:
        # A launcher of pid 1 is a launcher that is gone: the daemon was
        # re-parented to init and has lost it, so any tty the kernel still
        # reports for pid 1 is stale and must not count as the daemon's.
        raise SessionRefusal(NO_TERMINAL)
    facts = (read_process if reader is None else reader)(parent)
    if facts is None or facts.tty == 0:
        raise SessionRefusal(NO_TERMINAL)


def verify_start(extra_programs: "Tuple[str, ...]" = ()) -> None:
    """The two checks `start` and `stop` run: ancestry first, then terminal."""
    check_ancestry(extra_programs)
    check_terminal()


def verify_daemon(
    extra_programs: "Tuple[str, ...]" = (),
    *,
    parent_pid: Optional[int] = None,
) -> None:
    """The two checks the daemon runs: ancestry first, then its terminal rule."""
    check_ancestry(extra_programs)
    check_daemon_terminal(parent_pid=parent_pid)
