"""Linux peer facts: SO_PEERCRED and SO_PEERPIDFD held by a pidfd, and /proc reads."""

from __future__ import annotations

import os
import signal
import socket
import struct
import threading
from typing import Callable, Dict, FrozenSet, List, Optional, Set, Tuple

from keysteward.peer.base import FileId, HeldFile, PidRace, ProcInfo, WalkRules
from keysteward.peer.launch import SCRIPT_FD, LauncherPin, LauncherRules, RefuseRules

# Socket options (values from the kernel headers; the socket module names them
# only on some builds).
SOL_SOCKET_LINUX = 1
SO_PEERCRED_LINUX = 17
SO_PEERPIDFD_LINUX = 77


def _split_nul(raw: bytes) -> List[bytes]:
    return [part for part in raw.split(b"\0") if part]


def parse_cmdline(raw: bytes) -> Tuple[str, ...]:
    """argv from /proc/<pid>/cmdline: every argument ends in a NUL, and an empty one stays.

    Dropping empty arguments would shift the ones after them, so the walk could
    read a different argument list than the process received.
    """
    if not raw:
        return ()
    return tuple(
        a.decode(errors="replace") for a in raw.removesuffix(b"\0").split(b"\0")
    )


def parse_proc_stat(text: str) -> Optional[Tuple[int, int]]:
    """(parent pid, start time in ticks) from /proc/<pid>/stat.

    The command name sits in parentheses and may hold spaces and parentheses, so
    the fields are counted from the last closing one.
    """
    fields = text.rpartition(")")[2].split()
    if len(fields) < 20:
        return None
    try:
        return int(fields[1]), int(fields[19])
    except ValueError:
        return None


def _pidfd_alive(pidfd: int) -> bool:
    """Whether the process behind the pidfd is still unreaped, so its pid is still its own."""
    send = getattr(signal, "pidfd_send_signal", None)
    if send is None:
        return False
    try:
        send(pidfd, 0)
    except OSError:
        return False
    return True


def _kernel_has_peerpidfd() -> bool:
    """Whether this kernel answers SO_PEERPIDFD (Linux 6.5 and later)."""
    left, right = socket.socketpair()
    try:
        os.close(left.getsockopt(SOL_SOCKET_LINUX, SO_PEERPIDFD_LINUX))
        return True
    except OSError:
        return False
    finally:
        left.close()
        right.close()


class LinuxInspector:
    """The Linux kernel's view of a connection and of a process.

    The peer comes from SO_PEERCRED, and SO_PEERPIDFD hands over a pidfd that
    stays open until `release`: a pid is reused only after the process is
    reaped, so a pidfd that still reports a live process after the /proc reads
    proves those reads saw the peer and no later holder of its pid. SO_PEERPIDFD
    is required (Linux 6.5 and later); a connection whose pidfd cannot be taken
    is refused.

    Program, arguments, environment names and parent come from /proc, read once
    per request, with the kernel-held facts the launcher walk judges: the file the
    executable is, the file held at descriptor 9, the working directory and the two
    namespace ids. Arguments are read but never decide a match for an interpreter.
    A client that is not dumpable cannot be read by a same-user process, so it is
    refused, as is any process the kernel hides.
    """

    def __init__(
        self,
        proc_root: str = "/proc",
        pidfd_alive: Callable[[int], bool] = _pidfd_alive,
        pin: Optional[LauncherPin] = None,
    ) -> None:
        self._proc = proc_root
        self.pin = pin
        self._pidfd_alive = pidfd_alive
        # Each connection is verified on its own thread, so each holds its own pidfd.
        self._held = threading.local()

    def peer(self, conn: socket.socket) -> Optional[Tuple[int, int]]:
        self.release()
        try:
            cred = conn.getsockopt(
                SOL_SOCKET_LINUX, SO_PEERCRED_LINUX, struct.calcsize("=iII")
            )
            pid, uid, _ = struct.unpack("=iII", cred)
            pidfd = conn.getsockopt(SOL_SOCKET_LINUX, SO_PEERPIDFD_LINUX)
        except (OSError, struct.error):
            return None
        if pid <= 0:
            if pidfd is not None:
                os.close(pidfd)
            return None
        self._held.pidfd = pidfd
        self._held.pid = pid
        return uid, pid

    def walk_rules(self, sanctioned: Dict[str, str], own_uid: int) -> WalkRules:
        """Judged by the launcher's kernel-held facts; with no launcher, nothing matches."""
        if self.pin is None:
            return RefuseRules()
        return LauncherRules(self.pin, sanctioned, own_uid, self.info)

    def release(self) -> None:
        pidfd = getattr(self._held, "pidfd", None)
        self._held.pidfd = None
        self._held.pid = 0
        if pidfd is not None:
            os.close(pidfd)

    def _check_alive(self, pid: int) -> None:
        pidfd = getattr(self._held, "pidfd", None)
        if (
            pidfd is not None
            and pid == getattr(self._held, "pid", 0)
            and not self._pidfd_alive(pidfd)
        ):
            raise PidRace(pid)

    def info(self, pid: int) -> Optional[ProcInfo]:
        folder = os.path.join(self._proc, str(pid))
        try:
            uid = os.stat(folder).st_uid
            exec_path = os.readlink(os.path.join(folder, "exe"))
            argv = parse_cmdline(_read_bytes(folder, "cmdline"))
            env_names = frozenset(
                entry.split(b"=", 1)[0].decode(errors="replace")
                for entry in _split_nul(_read_bytes(folder, "environ"))
                if b"=" in entry
            )
            with open(os.path.join(folder, "stat"), errors="replace") as fh:
                stat_fields = parse_proc_stat(fh.read())
        except OSError:
            self._check_alive(pid)
            return None
        if stat_fields is None:
            self._check_alive(pid)
            return None
        ppid, started = stat_fields
        info = ProcInfo(
            pid=pid,
            ppid=ppid,
            uid=uid,
            started=(started, 0),
            exec_path=exec_path,
            argv=argv,
            env_names=env_names,
            exe_id=_file_id(os.path.join(folder, "exe")),
            held=_held_file(folder, SCRIPT_FD),
            cwd=_link(folder, "cwd"),
            namespaces=_namespaces(folder),
            children=_children(folder),
        )
        # The liveness check comes last, so every /proc read above is covered by
        # it: a pidfd that still reports a live process proves those reads saw
        # the peer and no later holder of its pid.
        self._check_alive(pid)
        return info


def _link(folder: str, name: str) -> Optional[str]:
    try:
        return os.readlink(os.path.join(folder, name))
    except OSError:
        return None


def _file_id(path: str) -> Optional[FileId]:
    """Which file a /proc link leads to, whatever it is called or mounted as."""
    try:
        info = os.stat(path)
    except OSError:
        return None
    return (info.st_dev, info.st_ino)


def _held_file(folder: str, fd: int) -> Optional[HeldFile]:
    name = os.path.join("fd", str(fd))
    ident, path = _file_id(os.path.join(folder, name)), _link(folder, name)
    return HeldFile(ident, path) if ident is not None and path is not None else None


def _children(folder: str) -> Optional[FrozenSet[int]]:
    """Every child of every task of the process, or None when it cannot be listed.

    The file exists only on a kernel built with CONFIG_PROC_CHILDREN, and a missing
    or unreadable one must read as unknown, never as no children.
    """
    found: Set[int] = set()
    try:
        tasks = os.listdir(os.path.join(folder, "task"))
        if not tasks:
            return None
        for task in tasks:
            with open(os.path.join(folder, "task", task, "children")) as fh:
                found.update(int(pid) for pid in fh.read().split())
    except (OSError, ValueError):
        return None
    return frozenset(found)


def _namespaces(folder: str) -> Optional[Tuple[str, str]]:
    user, mount = _link(folder, "ns/user"), _link(folder, "ns/mnt")
    return (user, mount) if user is not None and mount is not None else None


def _read_bytes(folder: str, name: str) -> bytes:
    with open(os.path.join(folder, name), "rb") as fh:
        return fh.read()
