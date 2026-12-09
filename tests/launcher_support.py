"""Helpers for the launcher tests: a fake /proc that carries the kernel-held facts.

The facts the Linux walk reads (the executable's file, the script held at descriptor
9, the working directory, the namespaces) are links under /proc/<pid>. A fake tree
reproduces them with symlinks to real files, so inode comparisons are real ones.
"""

import os
import shutil
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from keysteward.peer import base as pbase
from keysteward.peer import launch as plaunch
from keysteward.peer import linux as plinux

NS = ("user:[4026531837]", "mnt:[4026531841]")
OTHER_NS = ("user:[4026539999]", "mnt:[4026539998]")


def write_launch_proc(
    root: Path,
    pid: int,
    *,
    exe: Path,
    argv: Tuple[str, ...],
    ppid: int = 1,
    env: Tuple[str, ...] = (),
    cwd: str = "/",
    held: Optional[Path] = None,
    ns: Optional[Tuple[str, str]] = NS,
    start: int = 100,
    children: Optional[Tuple[int, ...]] = None,
) -> Path:
    """One /proc/<pid> folder with the facts the launcher walk reads."""
    folder = root / str(pid)
    folder.mkdir()
    (folder / "exe").symlink_to(exe)
    (folder / "cmdline").write_bytes(b"".join(a.encode() + b"\0" for a in argv))
    (folder / "environ").write_bytes(b"".join(f"{n}=x\0".encode() for n in env))
    (folder / "stat").write_text(
        f"{pid} (a) b) S {ppid} 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {start} 0 0\n"
    )
    (folder / "cwd").symlink_to(cwd)
    if children is not None:
        (folder / "task" / str(pid)).mkdir(parents=True)
        (folder / "task" / str(pid) / "children").write_text(
            "".join(f"{child} " for child in children)
        )
    if held is not None:
        (folder / "fd").mkdir()
        (folder / "fd" / "9").symlink_to(held)
    if ns is not None:
        (folder / "ns").mkdir()
        (folder / "ns" / "user").symlink_to(ns[0])
        (folder / "ns" / "mnt").symlink_to(ns[1])
    return folder


class Machine:
    """A launcher, an interpreter, a sanctioned script and a native tool, as real files."""

    def __init__(self, base: Path) -> None:
        self.base = base
        self.folder = base / "native"
        self.folder.mkdir()
        self.launcher = self.folder / plaunch.LAUNCHER_FILE
        self.launcher.write_bytes(b"\x7fELF launcher stand-in\n")
        self.launcher.chmod(0o755)
        self.interpreter = base / "python3.12"
        self.interpreter.write_bytes(b"\x7fELF interpreter stand-in\n")
        self.interpreter.chmod(0o755)
        self.script = base / "bin" / "tool"
        self.script.parent.mkdir()
        self.script.write_text("# sanctioned script\n")
        self.script.chmod(0o755)
        self.native = base / "bin" / "native-tool"
        self.native.write_bytes(b"\x7fELF native tool stand-in\n")
        self.native.chmod(0o755)
        self.proc = base / "proc"
        self.proc.mkdir()
        self.sanctioned: Dict[str, str] = {
            "tool": str(self.script),
            "native-tool": str(self.native),
        }

    def pin(self, namespaces: Tuple[str, str] = NS) -> plaunch.LauncherPin:
        return plaunch.LauncherPin(
            path=str(self.launcher),
            digest="0" * 64,
            launcher=plaunch.file_id(str(self.launcher)),
            interpreter_path=str(self.interpreter),
            interpreter=plaunch.file_id(str(self.interpreter)),
            namespaces=namespaces,
        )

    def inspector(
        self, pin: Optional[plaunch.LauncherPin] = None, alive: bool = True
    ) -> plinux.LinuxInspector:
        return plinux.LinuxInspector(
            proc_root=str(self.proc),
            pidfd_alive=lambda fd: alive,
            pin=pin if pin is not None else self.pin(),
        )

    def verifier(self, inspector: Any = None) -> pbase.PeerVerifier:
        return pbase.PeerVerifier(
            inspector if inspector is not None else self.inspector(),
            self.sanctioned,
            os.getuid(),
        )

    def copy(self, source: Path, name: str) -> Path:
        target = self.base / name
        shutil.copyfile(source, target)
        target.chmod(0o755)
        return target

    # The honest chain: a client (10) under the tool's interpreter (20) under the launcher (30).
    def honest_chain(
        self,
        *,
        launcher_exe: Optional[Path] = None,
        held: Optional[Path] = None,
        launcher_argv: Optional[Tuple[str, ...]] = None,
        launcher_cwd: str = "/",
        interpreter_exe: Optional[Path] = None,
        launcher_ns: Tuple[str, str] = NS,
        client_ns: Tuple[str, str] = NS,
        tool_ns: Tuple[str, str] = NS,
        launcher_env: Tuple[str, ...] = (),
        launcher_children: Optional[Tuple[int, ...]] = (20,),
    ) -> None:
        write_launch_proc(
            self.proc,
            10,
            exe=self.interpreter,
            argv=("python3", "-I", "/x/client"),
            ppid=20,
            ns=client_ns,
        )
        write_launch_proc(
            self.proc,
            20,
            exe=interpreter_exe or self.interpreter,
            argv=("python3", "-I", str(self.script)),
            ppid=30,
            ns=tool_ns,
        )
        write_launch_proc(
            self.proc,
            30,
            exe=launcher_exe or self.launcher,
            argv=launcher_argv or (str(self.launcher), str(self.script)),
            ppid=1,
            cwd=launcher_cwd,
            held=held or self.script,
            ns=launcher_ns,
            env=launcher_env,
            children=launcher_children,
        )

    # A native tool started through the launcher: a client (10) under the tool (20)
    # under the launcher (30), which holds the tool's own file.
    def native_chain(
        self,
        *,
        tool_exe: Optional[Path] = None,
        held: Optional[Path] = None,
        launcher_argv: Optional[Tuple[str, ...]] = None,
        tool_ns: Tuple[str, str] = NS,
        launcher_children: Optional[Tuple[int, ...]] = (20,),
    ) -> None:
        write_launch_proc(
            self.proc,
            10,
            exe=self.interpreter,
            argv=("python3", "-I", "/x/client"),
            ppid=20,
        )
        write_launch_proc(
            self.proc,
            20,
            exe=tool_exe or self.native,
            argv=(str(self.native),),
            ppid=30,
            ns=tool_ns,
        )
        write_launch_proc(
            self.proc,
            30,
            exe=self.launcher,
            argv=launcher_argv or (str(self.launcher), str(self.native)),
            ppid=1,
            held=held or self.native,
            children=launcher_children,
        )


class Conn:
    """A connection whose kernel answers come from the test."""

    # The sentinel default: the kernel answers SO_PEERPIDFD with a fresh fd.
    NO_PIDFD_SENTINEL = object()

    def __init__(self, pid: int, pidfd: Any = NO_PIDFD_SENTINEL) -> None:
        import struct

        self.cred = struct.pack("=iII", pid, os.getuid(), 0)
        self.pid = pid
        self.pidfd = pidfd

    def getsockopt(self, level: int, option: int, size: int = 0) -> Any:
        import errno

        if (level, option) == (plinux.SOL_SOCKET_LINUX, plinux.SO_PEERCRED_LINUX):
            return self.cred
        if (level, option) == (plinux.SOL_SOCKET_LINUX, plinux.SO_PEERPIDFD_LINUX):
            if self.pidfd is None:
                raise OSError(errno.ENOPROTOOPT, "no pidfd on this kernel")
            if self.pidfd is Conn.NO_PIDFD_SENTINEL:
                # A fresh descriptor each time: the inspector closes it on release.
                # With a real process behind the pid, hand out a real pidfd so the
                # inspector's pidfd_send_signal liveness check works; when there is
                # no real process (no pidfd_open support or the open fails), fall
                # back to the null-device descriptor, whose liveness stand-in the
                # test supplies itself.
                pidfd_open = getattr(os, "pidfd_open", None)
                if pidfd_open is not None:
                    try:
                        return pidfd_open(self.pid)
                    except OSError:
                        pass
                return os.open(os.devnull, os.O_RDONLY)
            return self.pidfd
        raise OSError("not offered")
