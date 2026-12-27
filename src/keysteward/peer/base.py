"""Peer identity: the process facts, the inspector interface and the walk.

On macOS the walk guards against accidental use. It is not a security boundary
against software running as the same user.
"""

from __future__ import annotations

import os
import re
import socket
import stat
import sys
from dataclasses import dataclass, field, replace
from typing import Dict, FrozenSet, List, Optional, Protocol, Tuple

from keysteward.errors import BrokerError
from keysteward.trust import check_trusted_path

# Peer is depth 0; a sanctioned tool must be found within this many parents.
MAX_ANCESTOR_DEPTH = 4

# The C library loads converter and locale code from the folders these name, when a
# program converts a character set or sets a locale. The daemon drops them from its
# own environment and the peer checks refuse them, from this one list.
LIBC_MODULE_NAMES = frozenset({"GCONV_PATH", "LOCPATH", "NLSPATH"})

# Interpreter and loader variables that run other code inside a sanctioned tool.
# Each name was measured or is documented to make its interpreter load or run
# code the script does not name.
INJECTION_ENV = LIBC_MODULE_NAMES | frozenset(
    {
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "PYTHONINSPECT",
        "NODE_OPTIONS",
        "PYTHONUSERBASE",
        "BASH_ENV",
        "PERL5OPT",
        "RUBYOPT",
        "RUBYLIB",
        "PERL5LIB",
        "NODE_PATH",
        "PERLLIB",
        "PERL5DB",
        "PERL5DB_THREADED",
        # An exported SHELLOPTS=xtrace with a command substitution in PS4 runs it.
        "SHELLOPTS",
        "BASHOPTS",
        "PS4",
        "ENV",
        "FPATH",
        # zsh reads $ZDOTDIR/.zshenv for every script.
        "ZDOTDIR",
        "GEM_PATH",
        "GEM_HOME",
        "GEM_SPEC_CACHE",
        "RUBYGEMS_GEMDEPS",
        "BUNDLE_GEMFILE",
        "BUNDLE_PATH",
        # Node's compile cache is the same forged-bytecode path as the Python one.
        "NODE_COMPILE_CACHE",
    }
)
# An exported bash function (BASH_FUNC_name%%) replaces a command the script calls.
INJECTION_ENV_PREFIXES = ("DYLD_", "LD_", "BASH_FUNC_")
# Python is checked by allow-list: PYTHONPYCACHEPREFIX loads forged bytecode under
# the genuine script and argv, and a denylist missed it. A name starting with
# PYTHON is refused unless it is here. These two only change buffering or whether
# .pyc files are written, never which code loads. PYTHONIOENCODING and PYTHONUTF8
# are left out on purpose: the first imports a codec module chosen by the caller,
# the second changes how .pth files decode.
PYTHON_ENV_PREFIX = "PYTHON"
PYTHON_ENV_ALLOWED = frozenset({"PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE"})
# Interpreter flags before the script that change nothing about what runs, per
# interpreter family. A flag is only harmless for the family that defines it: -s makes
# a shell read its program from stdin (the script path becomes $1), -I is an include
# folder for perl and ruby, and -E is code for them. Every flag outside the family's
# set is refused, which covers -c, -m and -.
PYTHON_HARMLESS_FLAGS = frozenset({"-u", "-B", "-E", "-s", "-S", "-I", "-P"})
# zsh reads the user's startup files before the script; -f only turns them off.
HARMLESS_FLAGS_BY_NAME = {"zsh": frozenset({"-f"})}


def harmless_flags(name: str) -> "frozenset[str]":
    """The flags that may precede the script for the interpreter called `name`."""
    name = name.lower()
    if name.startswith("python"):
        return PYTHON_HARMLESS_FLAGS
    return HARMLESS_FLAGS_BY_NAME.get(name, frozenset())


INTERPRETER = re.compile(r"^(python[\d.]*|node|bash|sh|zsh|dash|ruby|perl)$")
PYTHON_PROGRAM = re.compile(r"^python[\d.]*$")
# /bin/sh is bash or dash underneath on the systems this layer serves.
SH_BINARIES = frozenset({"sh", "bash", "dash"})
# No supported kernel honours a longer first line.
FIRST_LINE_MAX = 512
# A Python tool the broker sanctions must run isolated: -I alone, or -E with -s and
# -P. -E alone still reads the user site (a .pth file there runs code) and puts the
# script's own folder first on sys.path, where a file can shadow a standard module.
ISOLATING_FLAG_SETS = (frozenset({"-I"}), frozenset({"-E", "-s", "-P"}))
# macOS's Python launcher records the path it was started as in this variable, and
# Python takes sys.executable and the venv lookup from it, so a PATH-swapped venv
# interpreter shows up here and nowhere else the kernel reports. It is the one
# environment value the inspector keeps.
PYTHON_LAUNCHER_ENV = "__PYVENV_LAUNCHER__"
# Stands in for the value when the record appears twice; it is not an absolute path.
DUPLICATE_LAUNCHER = "(duplicate launcher record)"
# Where a sanctioned tool's interpreter may live when the operator names no exact
# interpreter: the system and package-manager install folders. `env python3` finds the
# interpreter through the caller's PATH, so without a pin a caller could put its own
# python3 first.
DEFAULT_INTERPRETER_ROOTS = (
    "/opt/homebrew",
    "/usr/local",
    "/usr/bin",
    "/bin",
    "/Library/Frameworks/Python.framework",
    "/Library/Developer/CommandLineTools",
)


def is_python_env_refused(name: str) -> bool:
    return name.startswith(PYTHON_ENV_PREFIX) and name not in PYTHON_ENV_ALLOWED


def is_injection_env(name: str) -> bool:
    """True when an environment variable name can make a process run other code."""
    return (
        is_python_env_refused(name)
        or name in INJECTION_ENV
        or name.startswith(INJECTION_ENV_PREFIXES)
    )


# (device, inode): which file, whatever it is called or mounted as.
FileId = Tuple[int, int]


@dataclass(frozen=True)
class HeldFile:
    """A file a process holds open: which file, and the path the kernel reports for it."""

    ident: FileId
    path: str


@dataclass(frozen=True)
class ProcInfo:
    pid: int
    ppid: int
    uid: int
    started: Tuple[int, int]
    exec_path: str
    argv: Tuple[str, ...]
    # Names only, except the Python launcher value: no other value leaves the inspector.
    env_names: FrozenSet[str]
    # macOS only: the path a Python interpreter was started as (see PYTHON_LAUNCHER_ENV).
    launcher: Optional[str] = None
    # Linux only, left empty by the other layers: kernel-held facts about the process.
    exe_id: Optional[FileId] = None
    held: Optional[HeldFile] = None
    cwd: Optional[str] = None
    namespaces: Optional[Tuple[str, str]] = None
    # Linux only: the pids of every child of every task, or None when the kernel gives no list.
    children: Optional[FrozenSet[int]] = None


class Inspector(Protocol):
    def peer(self, conn: socket.socket) -> Optional[Tuple[int, int]]:
        """(user id, process id) of the other end of the connection."""
        ...

    def info(self, pid: int) -> Optional[ProcInfo]: ...

    def release(self) -> None:
        """Lets go of what `peer` held for this connection, once the verdict is made."""
        ...


@dataclass(frozen=True)
class PeerVerdict:
    tool: Optional[str]
    pid: int
    # Why a Linux walk refused, from a closed list; never a path or a value.
    why: Optional[str] = None
    # The processes the walk read, nearest the caller first, and the one that
    # matched a listed program. They feed the session label and are never part
    # of what a verdict is compared by.
    chain: Tuple[ProcInfo, ...] = field(default=(), compare=False)
    matched: Optional[ProcInfo] = field(default=None, compare=False)

    @property
    def allowed(self) -> bool:
        return self.tool is not None


@dataclass(frozen=True)
class Step:
    """What a rule set made of one process in the walk: a match, a refusal, or neither."""

    tool: Optional[str] = None
    refused: bool = False
    # A refusal's reason, or a hint kept in case nothing matches. Only a rule set
    # that sets `explains` has it reach the audit line.
    why: Optional[str] = None
    # A matched process whose facts are read again before the verdict stands.
    anchor: Optional[ProcInfo] = None
    # The process that matched, set by the walk itself and by no rule set.
    matched: Optional[ProcInfo] = None


CONTINUE = Step()

# The closed list of reasons a refusal can carry on the layers that judge by real
# path. Each is a fixed word: none names an argument, a variable, a path or a value.
PATH_REASONS = (
    "interpreter-flag",
    "not-isolated",
    "interpreter-untrusted",
    "interpreter-mismatch",
    "script-path",
    "login-shell",
    "env",
    "not-listed",
    "unreadable",
    "depth",
    "pid-race",
)


class WalkRules(Protocol):
    """How one counted process is judged. The walk itself is the same on every layer."""

    def examine(self, info: ProcInfo, below: Optional[ProcInfo]) -> Step:
        """`below` is the process visited just before this one, nearer the peer."""
        ...


# The longest path from a peer's argument vector that is resolved. A resolve of
# many short names grows with the square of the length, and the vector is the
# peer's to write; no file on a supported system has a longer name.
ARGUMENT_PATH_MAX = 4096


def resolve_argument_path(path: str) -> Optional[str]:
    """The real path of an argument, or None when it is too long to name a file."""
    if len(os.fsencode(path)) > ARGUMENT_PATH_MAX:
        return None
    return os.path.realpath(path)


def is_trusted_program(program: str, uid: int, name: str) -> bool:
    try:
        check_trusted_path(program, uid, f"sanctioned tool {name}")
    except (BrokerError, OSError):
        return False
    return True


NOT_ISOLATED = "not-isolated"
UNTRUSTED = "interpreter-untrusted"
MISMATCH = "interpreter-mismatch"


def first_line_interpreter(path: str) -> Optional[str]:
    """The interpreter the file's `#!` line names, or None when that is not certain."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        head = os.read(fd, FIRST_LINE_MAX + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    line = head.partition(b"\n")[0]
    if not line.startswith(b"#!") or len(line) > FIRST_LINE_MAX:
        return None
    words = re.split(rb"[ \t]+", line[2:].strip(b" \t"))
    if os.path.basename(words[0]) == b"env":
        words = words[1:]
        # `-S` takes its string attached or as the next word.
        if words and words[0].startswith(b"-S"):
            words = [word for word in (words[0][2:], *words[1:]) if word]
        # Any other env option or an assignment could change what runs.
        if not words or words[0].startswith(b"-") or b"=" in words[0]:
            return None
    name = os.path.basename(words[0]).decode(errors="replace").lower()
    return name if INTERPRETER.match(name) else None


def runs_first_line(running: str, path: str) -> bool:
    """True when the interpreter called `running` is the one the file at `path` names.

    Handed another language's file, an interpreter does not run that file's
    program.
    """
    named = first_line_interpreter(path)
    if named is None:
        return False
    if PYTHON_PROGRAM.match(named):
        return bool(PYTHON_PROGRAM.match(running))
    return running in (SH_BINARIES if named == "sh" else {named})


class PathRules:
    """macOS and Windows: a program, or the script an interpreter was given, by real path.

    On macOS this guards against accidental use and is not a security boundary
    against software running as the same user.
    """

    explains = True
    # The reason when the walk ends with no program matched and nothing to name.
    default_why = "not-listed"

    def __init__(
        self,
        sanctioned: Dict[str, str],
        own_uid: int,
        interpreters: Tuple[str, ...] = (),
        interpreter_roots: Optional[Tuple[str, ...]] = None,
    ) -> None:
        self._sanctioned = dict(sanctioned)
        self._own_uid = own_uid
        self._interpreters = tuple(interpreters)
        self._roots = tuple(
            DEFAULT_INTERPRETER_ROOTS
            if interpreter_roots is None
            else interpreter_roots
        )

    def examine(self, info: ProcInfo, below: Optional[ProcInfo]) -> Step:
        program = self._program(info)
        if isinstance(program, _Refused):
            return Step(refused=program.refuses, why=program.why)
        if isinstance(program, str):
            tool = self._sanctioned_tool(program)
            if tool is not None:
                # A tool run by an interpreter counts only when the interpreter
                # is trusted, isolated where it can be, and the one the file names.
                problem = self._python_run_problem(info) or self._mismatch(
                    info, program
                )
                if problem is not None:
                    return Step(why=problem)
                return Step(tool=tool)
        return CONTINUE

    def _program(self, info: ProcInfo) -> "str | None | _Refused":
        """The real path of what the process runs, or why it cannot be trusted."""
        if any(is_injection_env(name) for name in info.env_names):
            return _REFUSED_ENV
        executable = os.path.realpath(info.exec_path)
        base = os.path.basename(executable).lower()
        if not INTERPRETER.match(base):
            return executable
        allowed = harmless_flags(base)
        for argument in info.argv[1:]:
            if not argument.startswith("-"):
                # A shell whose argv[0] starts with "-" is a login shell and reads
                # the user's profile files before the script, whatever its flags.
                # A login shell with no script (a terminal's own) is not refused:
                # it names nothing, so the walk passes it.
                if info.argv[:1] and info.argv[0].startswith("-"):
                    return _REFUSED_LOGIN
                # A relative script path cannot be tied to a file safely.
                if not os.path.isabs(argument):
                    return _HINT_SCRIPT_PATH
                return resolve_argument_path(argument)
            if argument not in allowed:
                return _REFUSED_FLAG
        return None

    def _sanctioned_tool(self, program: str) -> Optional[str]:
        for name, configured in self._sanctioned.items():
            if os.path.realpath(configured) != program:
                continue
            if not is_trusted_program(program, self._own_uid, name):
                return None
            return name
        return None

    def _mismatch(self, info: ProcInfo, program: str) -> Optional[str]:
        running = os.path.basename(os.path.realpath(info.exec_path)).lower()
        # Any other executable is itself the program that matched.
        if not INTERPRETER.match(running) or runs_first_line(running, program):
            return None
        return MISMATCH

    def _python_run_is_sound(self, info: ProcInfo) -> bool:
        return self._python_run_problem(info) is None

    def _python_run_problem(self, info: ProcInfo) -> Optional[str]:
        """For a script run by Python: isolated flags and a trusted interpreter.

        None when both hold, otherwise the reason word: `not-isolated` for the
        flags, `interpreter-untrusted` for the interpreter or how it was started.

        The kernel reports the file that ran, which for a venv is its base
        interpreter; only the launcher record shows the path it was started as. So
        both are held to the same rule: either the exact path the operator listed
        (and the kernel's file is what that path resolves to), or a pinned folder
        with no venv in it. A start by bare name with no launcher record cannot be
        tied to a file, so it is refused.
        """
        executable = os.path.realpath(info.exec_path)
        name = os.path.basename(executable).lower()
        if not PYTHON_PROGRAM.match(name):
            if INTERPRETER.match(name):
                # Any other interpreter is judged by its argument alone, and a
                # program of the caller's own making can carry an interpreter's
                # name and never open the script. It must be a file the machine
                # installed: in a pinned folder, owned by this user or root, and
                # writable by no one else.
                if not (
                    self._under_roots(executable)
                    and interpreter_file_is_sound(executable, self._own_uid)
                ):
                    return UNTRUSTED
                # zsh reads the user's startup files before the script; only -f
                # (no startup files) keeps a planted one out of the process.
                if name == "zsh" and "-f" not in _leading_flags(info):
                    return NOT_ISOLATED
            return None
        flags = _leading_flags(info)
        if not any(needed <= flags for needed in ISOLATING_FLAG_SETS):
            return NOT_ISOLATED
        started = info.launcher or (info.argv[0] if info.argv else "")
        if not is_plain_absolute(started):
            return UNTRUSTED
        if started in self._interpreters:
            # An install that re-executes itself (a framework build's stub) runs a
            # file the listed path does not resolve to; that file must then be in a
            # pinned folder.
            kernel_ok = os.path.realpath(started) == executable or self._under_roots(
                executable
            )
            sound = kernel_ok and self._listed_is_trusted(started, executable)
        else:
            sound = (
                self._under_roots(executable)
                and self._under_roots(started)
                and not holds_venv_config(started)
                and not holds_venv_config(executable)
                and interpreter_file_is_sound(executable, self._own_uid)
                and interpreter_file_is_sound(os.path.realpath(started), self._own_uid)
            )
        return None if sound else UNTRUSTED

    def _under_roots(self, path: str) -> bool:
        return is_plain_absolute(path) and any(
            path.startswith(root.rstrip("/") + "/") for root in self._roots
        )

    def _listed_is_trusted(self, interpreter: str, executable: str) -> bool:
        """A listed interpreter is checked like any trusted file, in two parts.

        What the operator controls: the folders above the listed path, the path
        itself and any venv file beside it, each owned by this user or root and not
        writable by others. What it leads to: the same check. In both parts a
        file in a pinned folder gets the file's own owner and mode check instead of
        the folder walk, because a package manager's or installer's folders
        (Homebrew's, a python.org framework's) are group-writable and are the
        system's to keep, as they are for an unlisted interpreter.
        """
        try:
            folder = os.path.realpath(os.path.dirname(interpreter))
            # A listed path inside a pinned folder (a python.org framework's are
            # group-writable) is held to the file check below, as an unlisted one is.
            if not self._under_roots(os.path.join(folder, "x")):
                check_trusted_path(folder, self._own_uid, "a listed interpreter")
            info = os.lstat(interpreter)
            if info.st_uid not in (self._own_uid, 0):
                return False
            if not stat.S_ISLNK(info.st_mode) and not interpreter_stat_is_sound(
                info.st_uid, info.st_gid, info.st_mode, self._own_uid, admin_group_id()
            ):
                return False
            # A venv file is followed to what it leads to, whatever the link's own owner.
            for config in venv_configs(interpreter):
                if os.path.lexists(config):
                    check_trusted_path(config, self._own_uid, "a listed interpreter")
            for target in {os.path.realpath(interpreter), executable}:
                if self._under_roots(target):
                    if not interpreter_file_is_sound(target, self._own_uid):
                        return False
                else:
                    check_trusted_path(target, self._own_uid, "a listed interpreter")
        except (BrokerError, OSError):
            return False
        return True


def _leading_flags(info: ProcInfo) -> "set[str]":
    """The interpreter flags that come before the script in the argument vector."""
    flags: "set[str]" = set()
    for argument in info.argv[1:]:
        if not argument.startswith("-"):
            break
        flags.add(argument)
    return flags


def interpreter_file_is_sound(path: str, uid: int) -> bool:
    """The file itself is owned by this user or root and writable by no one else.

    A pinned folder is a path pin, not an identity check, and a package manager's
    folders are group-writable, so only the file is held to the rule. A file that is
    gone (replaced under a running process) is refused.
    """
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return interpreter_stat_is_sound(
        info.st_uid, info.st_gid, info.st_mode, uid, admin_group_id()
    )


def admin_group_id() -> Optional[int]:
    """The id of the group named admin on macOS, read at run time; None elsewhere or if absent.

    On macOS the admin group can already become root, and the python.org installer
    sets root:admin 0775 on its interpreter files, so that one owner and group may
    write the file. The id is looked up, not assumed.
    """
    if sys.platform != "darwin":
        return None
    try:
        import grp

        return grp.getgrnam("admin").gr_gid
    except (ImportError, KeyError):
        return None


def interpreter_stat_is_sound(
    owner: int, group: int, mode: int, own_uid: int, admin_gid: Optional[int]
) -> bool:
    """The owner, group and mode rule for an interpreter file, apart from the disk.

    Any write by others is refused. A group write is refused unless root owns the
    file and its group is the admin group (admin_gid, None when there is none).
    """
    if owner not in (own_uid, 0) or mode & 0o002:
        return False
    if not mode & 0o020:
        return True
    return admin_gid is not None and owner == 0 and group == admin_gid


def is_plain_absolute(path: str) -> bool:
    """An absolute path with no `..`, `.` or doubled slash, so it names one file by its spelling."""
    return bool(path) and os.path.isabs(path) and os.path.normpath(path) == path


def venv_configs(interpreter: str) -> Tuple[str, str]:
    """Where Python looks for pyvenv.cfg: beside the interpreter and one folder up."""
    folder = os.path.dirname(interpreter)
    return (
        os.path.join(folder, "pyvenv.cfg"),
        os.path.join(os.path.dirname(folder), "pyvenv.cfg"),
    )


def holds_venv_config(interpreter: str) -> bool:
    """True when pyvenv.cfg sits where Python looks for it: a venv.

    A venv loads its own site-packages, .pth files included, even in isolated
    mode. A venv built inside a pinned folder is refused here; one a same-user
    process writes into a pinned folder and then edits is the same-user residual
    the design states.
    """
    return any(os.path.lexists(config) for config in venv_configs(interpreter))


class PidRace(Exception):
    """The pid was reused between reads, so the identity no longer holds.

    `pid` is the process the race was seen at: the peer pid, or the PEERPID
    value when the race was seen before the peer read finished.
    """

    def __init__(self, pid: int = 0, message: str = "") -> None:
        super().__init__(message or f"pid {pid} was reused during the reads")
        self.pid = pid


class PeerVerifier:
    """Decides whether a connecting process is, or runs under, a sanctioned tool.

    An inspector that offers `walk_rules(sanctioned, own_uid)` chooses how each
    counted process is judged (Linux does); any other judges by real path.
    """

    def __init__(
        self,
        inspector: Inspector,
        sanctioned: Dict[str, str],
        own_uid: int,
        depth: int = MAX_ANCESTOR_DEPTH,
        interpreters: Tuple[str, ...] = (),
        interpreter_roots: Optional[Tuple[str, ...]] = None,
    ) -> None:
        self._inspector = inspector
        self._own_uid = own_uid
        self._depth = depth
        choose = getattr(inspector, "walk_rules", None)
        self._rules: WalkRules = (
            choose(dict(sanctioned), own_uid)
            if choose is not None
            else PathRules(sanctioned, own_uid, interpreters, interpreter_roots)
        )
        # Only the rule sets that name a reason put one in the audit line.
        self._explains = bool(getattr(self._rules, "explains", False))
        self._default_why = str(getattr(self._rules, "default_why", "no-launcher"))

    def verify(self, conn: socket.socket) -> PeerVerdict:
        try:
            return self._verify(conn)
        finally:
            self._inspector.release()

    def _verify(self, conn: socket.socket) -> PeerVerdict:
        try:
            peer = self._inspector.peer(conn)
        except PidRace as exc:
            return PeerVerdict(None, exc.pid, why="pid-race")
        if peer is None:
            # A NoInspector's reason names why the layer is not serving at all.
            return PeerVerdict(
                None, 0, why=getattr(self._inspector, "refusal_why", None)
            )
        uid, pid = peer
        try:
            return self._judge(uid, pid)
        except PidRace:
            # A recycled pid cannot be told apart from the peer, so the verdict
            # is built here and carried even by rules that explain nothing.
            return PeerVerdict(None, pid, why="pid-race")

    def _judge(self, uid: int, pid: int) -> PeerVerdict:
        if uid != self._own_uid:
            return self._refused(pid, None)
        first = self._inspector.info(pid)
        if first is None:
            return self._refused(pid, "unreadable")
        visited: List[ProcInfo] = []
        step = self._walk(first, visited)
        # The pid must still be the same process, so a recycled pid is no match.
        again = self._inspector.info(pid)
        if step.tool is None:
            return self._refused(pid, step.why)
        if again is None:
            return self._refused(pid, "unreadable")
        if again.started != first.started or again.exec_path != first.exec_path:
            return self._refused(pid, "unreadable")
        if step.anchor is not None and not self._unchanged(step.anchor):
            return self._refused(pid, "launcher-disagreement")
        return PeerVerdict(step.tool, pid, chain=tuple(visited), matched=step.matched)

    def _refused(self, pid: int, why: Optional[str]) -> PeerVerdict:
        if not self._explains:
            return PeerVerdict(None, pid)
        return PeerVerdict(None, pid, why or self._default_why)

    def _unchanged(self, anchor: ProcInfo) -> bool:
        """The matched ancestor, read again, is the same process with the same facts."""
        return self._inspector.info(anchor.pid) == anchor

    def _walk(self, start: ProcInfo, visited: List[ProcInfo]) -> Step:
        info: Optional[ProcInfo] = start
        below: Optional[ProcInfo] = None
        hint: Optional[str] = None
        for _ in range(self._depth + 1):
            if info is None:
                return Step(why="unreadable")
            if info.uid != self._own_uid:
                return Step(why=hint)
            visited.append(info)
            step = self._rules.examine(info, below)
            if step.tool is not None:
                return replace(step, matched=info)
            if step.refused:
                # An ancestor's environment is incidental to a reason found nearer
                # the caller, so the nearer one is the one to fix first.
                why = hint if step.why == "env" and hint is not None else step.why
                return Step(refused=True, why=why)
            hint = hint or step.why
            if info.ppid <= 1:
                return Step(why=hint)
            below, info = info, self._inspector.info(info.ppid)
        return Step(why="depth")


class _Refused:
    """What `PathRules._program` says when a process cannot be judged by its path.

    `refuses` ends the walk with a refusal; otherwise the reason is only a hint kept
    in case nothing further up matches.
    """

    def __init__(self, why: str, refuses: bool = True) -> None:
        self.why = why
        self.refuses = refuses


_REFUSED_ENV = _Refused("env")
_REFUSED_FLAG = _Refused("interpreter-flag")
_REFUSED_LOGIN = _Refused("login-shell")
_HINT_SCRIPT_PATH = _Refused("script-path", refuses=False)
