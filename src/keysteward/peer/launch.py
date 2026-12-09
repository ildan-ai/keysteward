"""The Linux walk: every sanctioned program is matched only through the native launcher.

The launcher (`native/ks-launch.c`) is the one process whose name for a tool the broker
believes. The broker reads its kernel-held facts: the file its executable is, the
file it holds open at descriptor 9, its working directory and its namespaces. It never
believes an interpreter's argument vector, which any same-user process can rewrite
after the interpreter starts, and it never matches a native program by itself: a
process's environment is read from its own writable memory, so a program that wipes
it could hide a preload that the launcher would have refused before it started.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from keysteward.errors import BrokerError
from keysteward.peer.base import (
    CONTINUE,
    INTERPRETER,
    FileId,
    ProcInfo,
    Step,
    is_injection_env,
    is_trusted_program,
    resolve_argument_path,
)
from keysteward.trust import check_trusted_path

NATIVE_FOLDER = "_native"
LAUNCHER_FILE = "ks-launch"
INTERPRETER_LINK = "ks-python"
DIGEST_FILE = "ks-launch.sha256"
SELFCHECK_FILE = "selfcheck.py"
# The descriptor number the launcher holds the script at; the C source says the same.
SCRIPT_FD = 9
# Names the launcher refuses beyond the broker's own list. See native/ks-launch.c.
LAUNCHER_EXTRA_NAMES = frozenset({"GLIBC_TUNABLES"})
PYTHON_BINARY = re.compile(r"^python[\d.]*$")
ELF_MAGIC = b"\x7fELF"
WHEEL_HINT = (
    "this install has no launcher; on Linux install the platform wheel for this "
    "machine's architecture (a pip too old for the tags, or an architecture "
    "with no wheel, gets the pure wheel)"
)

# The closed list of reasons a Linux refusal can carry in the audit line.
REASONS = (
    "interpreter-direct",
    "native-direct",
    "launcher-script-unsanctioned",
    "launcher-disagreement",
    "namespace",
    "interpreter",
    "no-launcher",
    "unreadable",
    "env",
    "depth",
    "pid-race",
    "kernel",
    "symbol",
)


class LauncherError(BrokerError):
    """The launcher cannot be trusted; `step` names the first thing that failed."""

    def __init__(self, step: str, message: str) -> None:
        super().__init__(message)
        self.step = step


@dataclass(frozen=True)
class LauncherPin:
    """What the broker holds about the launcher after the start checks."""

    path: str
    digest: str
    launcher: FileId
    interpreter_path: str
    interpreter: FileId
    # The broker's own user and mount namespace ids.
    namespaces: Tuple[str, str]


def native_folder() -> str:
    return os.path.join(os.path.dirname(os.path.dirname(__file__)), NATIVE_FOLDER)


def file_id(path: str) -> FileId:
    info = os.stat(path)
    return (info.st_dev, info.st_ino)


def own_namespaces(proc_root: str = "/proc") -> Tuple[str, str]:
    return (
        os.readlink(os.path.join(proc_root, "self", "ns", "user")),
        os.readlink(os.path.join(proc_root, "self", "ns", "mnt")),
    )


def sha256_of(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 16), b""):
            digest.update(block)
    return digest.hexdigest()


def _launcher_file(folder: str, uid: int) -> Tuple[str, str]:
    path = os.path.join(folder, LAUNCHER_FILE)
    if not os.path.isfile(path) or os.path.islink(path):
        raise LauncherError("launcher file", WHEEL_HINT)
    try:
        real = check_trusted_path(path, uid, "the launcher")
    except BrokerError as exc:
        raise LauncherError("launcher folders", str(exc)) from None
    except OSError as exc:
        raise LauncherError(
            "launcher file", f"cannot read the launcher: {exc}"
        ) from None
    return path, real


def _digest(folder: str, path: str) -> str:
    try:
        with open(os.path.join(folder, DIGEST_FILE)) as fh:
            expected = fh.read().split()[0]
        actual = sha256_of(path)
    except (OSError, IndexError):
        raise LauncherError(
            "digest", "the launcher's digest file cannot be read"
        ) from None
    if actual != expected:
        raise LauncherError("digest", "the launcher does not match its recorded digest")
    return actual


def _interpreter(folder: str, uid: int) -> Tuple[str, FileId]:
    link = os.path.join(folder, INTERPRETER_LINK)
    try:
        target = os.readlink(link)
    except OSError:
        raise LauncherError(
            "interpreter link", f"{link} is missing; run `keysteward launcher install`"
        ) from None
    if not os.path.isabs(target):
        raise LauncherError("interpreter link", f"{link} must name an absolute path")
    try:
        real = check_trusted_path(target, uid, "the launcher's interpreter")
        with open(real, "rb") as fh:
            magic = fh.read(4)
        found = file_id(real)
    except BrokerError as exc:
        raise LauncherError("interpreter link", str(exc)) from None
    except OSError as exc:
        raise LauncherError(
            "interpreter link", f"cannot read the interpreter: {exc}"
        ) from None
    if not PYTHON_BINARY.match(os.path.basename(real).lower()) or magic != ELF_MAGIC:
        raise LauncherError(
            "interpreter link",
            f"{real} is not a Python interpreter binary (a shell shim is refused)",
        )
    return real, found


def load_pin(
    uid: int,
    folder: Optional[str] = None,
    namespaces: Optional[Tuple[str, str]] = None,
) -> LauncherPin:
    """The launcher and its interpreter, checked and pinned by inode, or why not."""
    where = native_folder() if folder is None else folder
    path, real = _launcher_file(where, uid)
    digest = _digest(where, real)
    interpreter_path, interpreter = _interpreter(where, uid)
    try:
        ids = own_namespaces() if namespaces is None else namespaces
        launcher = file_id(real)
    except OSError as exc:
        raise LauncherError(
            "namespaces", f"cannot read this process's namespaces: {exc}"
        ) from None
    return LauncherPin(path, digest, launcher, interpreter_path, interpreter, ids)


def launcher_refuses(name: str) -> bool:
    """The names the launcher exits on: the broker's own list and one loader tunable."""
    return is_injection_env(name) or name in LAUNCHER_EXTRA_NAMES


class RefuseRules:
    """No launcher is pinned, so no process can be matched, and the reason is the same."""

    explains = True

    def __init__(self, why: str = "no-launcher") -> None:
        self._why = why

    def examine(self, info: ProcInfo, below: Optional[ProcInfo]) -> Step:
        return Step(refused=True, why=self._why)


class LauncherRules:
    """Judges each counted process by kernel-held facts, never by an interpreter's argument vector."""

    explains = True

    def __init__(
        self,
        pin: LauncherPin,
        sanctioned: Dict[str, str],
        own_uid: int,
        read: Callable[[int], Optional[ProcInfo]],
    ):
        self._pin = pin
        self._sanctioned = dict(sanctioned)
        self._own_uid = own_uid
        self._read = read

    def examine(self, info: ProcInfo, below: Optional[ProcInfo]) -> Step:
        if any(is_injection_env(name) for name in info.env_names):
            return _refuse("env")
        if info.exe_id is None or info.namespaces is None:
            return _refuse("unreadable")
        if info.namespaces != self._pin.namespaces:
            return _refuse("namespace")
        if info.exe_id == self._pin.launcher:
            return self._launcher(info, below)
        program = os.path.realpath(info.exec_path)
        if INTERPRETER.match(os.path.basename(program).lower()):
            # Never matched, whatever its argument vector says; the vector only
            # chooses the word in the audit line.
            return Step(why=self._direct_hint(info))
        return self._native(info, program)

    def _entries(self) -> List[Tuple[str, str, Optional[FileId]]]:
        found: List[Tuple[str, str, Optional[FileId]]] = []
        for name, configured in self._sanctioned.items():
            real = os.path.realpath(configured)
            try:
                found.append((name, real, file_id(real)))
            except OSError:
                found.append((name, real, None))
        return found

    def _launcher(self, info: ProcInfo, below: Optional[ProcInfo]) -> Step:
        held = info.held
        if held is None:
            return _refuse("unreadable")
        entry = next((e for e in self._entries() if e[2] == held.ident), None)
        if entry is None:
            return _refuse("launcher-script-unsanctioned")
        name, real, _ = entry
        if held.path != real or not self._argv_names(info, real):
            return _refuse("launcher-disagreement")
        if _is_native(real):
            # The launcher ran the held file itself, so the process below it is that file.
            if below is None or below.exe_id != held.ident:
                return _refuse("launcher-disagreement")
        elif below is None or below.exe_id != self._pin.interpreter:
            return _refuse("interpreter")
        # The process below must be the one the launcher forked, not a child that was
        # forked before the launcher took over its parent's pid. The launcher refuses
        # to start with a child; this is the broker's own reading of the same fact.
        if info.children is None:
            return _refuse("unreadable")
        if info.children != {below.pid}:
            return _refuse("launcher-disagreement")
        if not is_trusted_program(real, self._own_uid, name):
            return _refuse("launcher-script-unsanctioned")
        return Step(tool=name, anchor=info)

    @staticmethod
    def _argv_names(info: ProcInfo, real: str) -> bool:
        """The launcher's own argument, resolved from its working directory, is the held file."""
        if len(info.argv) < 2 or info.cwd is None:
            return False
        return resolve_argument_path(os.path.join(info.cwd, info.argv[1])) == real

    def _native(self, info: ProcInfo, program: str) -> Step:
        """A sanctioned native program never counts by itself; only a launcher above it does.

        The hint is kept, not a refusal: the launcher that started it is the next
        process up, and the walk ends with this word when none is found.
        """
        for _, real, ident in self._entries():
            if real == program and ident is not None and ident == info.exe_id:
                return Step(why="native-direct")
        return CONTINUE

    def _direct_hint(self, info: ProcInfo) -> Optional[str]:
        """`interpreter-direct` when an interpreter was handed a sanctioned script.

        Diagnosis only, never a match. A parent that was handed the same script as
        its first argument looks like a launcher run, so the word is left off and the
        walk ends with `no-launcher` if that parent is not the pinned launcher.
        """
        for argument in info.argv[1:]:
            if argument.startswith("-"):
                continue
            script = (
                resolve_argument_path(argument) if os.path.isabs(argument) else None
            )
            if script not in {real for _, real, _ in self._entries()}:
                return None
            parent = self._read(info.ppid) if info.ppid > 1 else None
            if parent is not None and parent.argv[1:2] == (argument,):
                return None
            return "interpreter-direct"
        return None


def _is_native(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(len(ELF_MAGIC)) == ELF_MAGIC
    except OSError:
        return False


def _refuse(why: str) -> Step:
    return Step(refused=True, why=why)
