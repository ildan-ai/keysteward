"""`keysteward start | stop | status | check | get | request`: the one command.

The verb is always the first argument. Nothing else is installed: there is one
console script, `keysteward`.
"""

from __future__ import annotations

import json
import math
import os
import select
import signal
import subprocess
import sys
import time
from typing import TYPE_CHECKING, Dict, List, Mapping, Optional, Sequence, Tuple

from keysteward.peer.base import LIBC_MODULE_NAMES
from keysteward.rotating_log import open_log_fd

if TYPE_CHECKING:
    from keysteward.config import Config
    from keysteward.family import Choice, Resolution

HINT = "keysteward is not running; start it in a terminal with keysteward start"
LEFTOVER_WARNING = (
    "warning: the old ildan-keysteward distribution is installed in this "
    "environment; create a new environment for the new one"
)
START_REFUSAL = (
    "refusing: starting keysteward is the operator's act; run it in a plain terminal"
)
# What `start` and `check` print when only a config of an earlier release exists.
# The line names the path the new release reads and the one thing to do.
PREVIOUS_CONFIG_LINE = (
    "keysteward: no config at {path}; a config left under the previous product "
    "name is not read. Copy it to that path; see the CHANGELOG entry for 3.0.0"
)
# What `status` and `stop` print in the same case: a note, never a refusal.
PREVIOUS_CONFIG_NOTE = (
    "a config under the previous product name exists and is not read; "
    "see the CHANGELOG entry for 3.0.0"
)
MIN_PYTHON = (3, 11)
CONTRACT_VERSION = 2
MAX_BEAT_AGE = 120
# How often start looks for the first status beat, and for how long.
START_POLL_SECONDS = 0.5
START_WAIT_SECONDS = 180
STOP_WAIT_SECONDS = 15
READY_WAIT_SECONDS = 5
DAEMON_MODULE = "keysteward.daemon"
HELP = (
    "  start   start the daemon in the background (run it in a plain terminal)\n"
    "  stop    stop the daemon this start recorded\n"
    "  status  report whether the daemon is alive and inside its cap\n"
    "  check   validate the config offline and print the paths and where each came from\n"
    "  add     add one key to the config, and with --restart apply it "
    "(run it in a plain terminal)\n"
    "  cut-session  cut one agent session off (run it in a plain terminal)\n"
    "  get     print one secret to a pipe, for a listed program\n"
    "  request  send one proxied request (body on standard input; --header NAME:VALUE)\n"
    "  --contract-version  print the client contract version"
)
CATEGORY = "A local credential broker."
LINUX_HELP = (
    "\n  launcher  install or check the launcher that a tool's first line names"
)


def _in_agent_session(extra: Sequence[str] = ()) -> bool:
    from keysteward.config import BUILTIN_AGENT_MARKERS

    return any(os.environ.get(name) for name in (*BUILTIN_AGENT_MARKERS, *extra))


def _say(text: str, *, err: bool = False) -> None:
    print(text, file=sys.stderr if err else sys.stdout, flush=True)


# ------------------------------- processes --------------------------------


def _ps(pid: int, field: str) -> Optional[str]:
    """One `ps` field of a process, or None when no such process exists.

    -ww keeps the command column whole: with no terminal, ps cuts it at 80 columns.
    """
    env = {**os.environ, "LC_ALL": "C"}
    result = subprocess.run(
        ["ps", "-ww", "-o", f"{field}=", "-p", str(pid)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    text = result.stdout.strip()
    return text if result.returncode == 0 and text else None


def process_alive(pid: int) -> bool:
    """Whether the process exists and is not a zombie waiting to be reaped."""
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    state = _ps(pid, "stat")
    return state is not None and not state.startswith("Z")


def runs_daemon(command: str) -> bool:
    """Whether a command line is a Python interpreter running this package's daemon.

    Matched by shape, not by a word anywhere in the line: the interpreter, then
    only flags, then `-m keysteward.daemon`.
    """
    parts = command.split()
    if not parts or not os.path.basename(parts[0]).lower().startswith("python"):
        return False
    rest = parts[1:]
    for index, word in enumerate(rest):
        if word == "-m":
            return rest[index + 1 : index + 2] == [DAEMON_MODULE]
        if not word.startswith("-"):
            return False
    return False


# What `start` runs, word for word after the interpreter: nothing between the flag and `-m`.
STARTED_ARGV_TAIL = ("-I", "-m", DAEMON_MODULE)


def starts_daemon_argv(argv: Sequence[str]) -> bool:
    """Whether an argument vector is exactly the one `start` gives the daemon.

    The interpreter, then `-I -m keysteward.daemon` and nothing else: no other flag,
    none that takes code or a script, no word after the module. It is a test of
    shape. It does not show which configuration or which code the process runs.
    """
    return (
        len(argv) == len(STARTED_ARGV_TAIL) + 1
        and os.path.basename(argv[0]).lower().startswith("python")
        and tuple(argv[1:]) == STARTED_ARGV_TAIL
    )


def is_broker(pid: int, recorded: Dict[str, str]) -> bool:
    """The pid is alive, runs the daemon, and is the process the pid file recorded."""
    if not process_alive(pid):
        return False
    command = _ps(pid, "command")
    started = _ps(pid, "lstart")
    return (
        command is not None
        and runs_daemon(command)
        and recorded.get("started") == started
        and recorded.get("command") == command
    )


# ------------------------------ state files -------------------------------


def _paths(resolution: Optional[Resolution] = None) -> Dict[str, str]:
    from keysteward import family

    if resolution is None:
        resolution = family.resolve()
    return {
        "state": resolution.state,
        "log": resolution.log.value,
        "pid": resolution.pid,
        "status": resolution.status.value,
    }


def _visible(text: str) -> str:
    """The text with each control character spelled out, so a path cannot fake a line."""
    return "".join(
        ch if ch.isprintable() else ch.encode("unicode_escape").decode() for ch in text
    )


def effective_path_lines(
    socket: str,
    log: str,
    status: str,
    sources: Mapping[str, str],
    service: Optional[str] = None,
) -> List[str]:
    """The block `start` prints: each path the daemon will use and where it came from."""
    lines = ["paths this start will use:"]
    for label, path in (("socket", socket), ("log", log), ("status", status)):
        source = sources[label]
        # A variable's name is a planted path and is shown as such.
        note = f"set by {source}" if source.startswith("KEYSTEWARD_") else source
        lines.append(f"  {label}: {_visible(path)} ({note})")
        if label == "socket" and isinstance(service, str):
            lines.append(f"  service: {service} (instance: the socket path)")
    return lines


def path_sources(
    config_socket: Optional[str], environ: Mapping[str, str]
) -> Dict[str, str]:
    """Where each path comes from: a variable name, the config, or the default.

    The socket order is the client's: variable, then config, then default. The
    variable is named, so an operator sees which one moved a path.
    """
    from keysteward import family

    socket = family.variable("socket", environ)
    log = family.variable("log", environ)
    status = family.variable("status", environ)
    return {
        "socket": (socket.name or "default")
        if socket is not None
        else ("config" if config_socket else "default"),
        "log": (log.name or "default") if log is not None else "default",
        "status": (status.name or "default") if status is not None else "default",
    }


def _origin_text(choice: Choice) -> str:
    """How one path's origin reads in the path lines: variable, config or default."""
    if choice.origin == "variable":
        return f"set by {choice.name}"
    return choice.origin  # "config" for a socket from the file, else "default"


def path_lines(resolution: Resolution, socket_choice: Choice) -> List[str]:
    """The header and path lines `status` and `check` print, in this order.

    The socket arrives as its own choice because the client's order - variable,
    then the config file's `socket` field, then the default - is applied by the
    caller, leniently where the verb must not fail.
    """
    from keysteward.family import Choice

    lines = ["paths:"]
    items: List[tuple[str, Choice]] = [
        ("config", resolution.config),
        ("state", Choice(resolution.state, None, "default")),
        ("socket", socket_choice),
        ("log", resolution.log),
        ("status", resolution.status),
        ("pid", Choice(resolution.pid, None, "default")),
    ]
    for label, choice in items:
        lines.append(f"  {label}: {_visible(choice.value)} ({_origin_text(choice)})")
    return lines


def _lenient_socket_choice(resolution: Resolution) -> Choice:
    """The socket as the client orders it, read leniently: any problem is "not set".

    `status` must never fail or refuse because of a config file it only peeks
    at, so a missing or unreadable file leaves the default in place.
    """
    from keysteward.config import PLATFORM, read_config_file, read_trusted_config
    from keysteward.errors import BrokerError
    from keysteward.family import Choice

    if resolution.socket.name is not None:
        return resolution.socket
    try:
        # Only a config the client would obey names a socket here.
        read = read_config_file if PLATFORM == "win32" else read_trusted_config
        configured = read(resolution.config.value).get("socket")
    except (OSError, BrokerError):
        configured = None
    if isinstance(configured, str) and configured:
        return Choice(configured, None, "config")
    return resolution.socket


def _named_path_problem(label: str, path: str) -> Optional[str]:
    """Why a variable-named path must not be written, or None when it may be.

    A parent that does not exist yet is no refusal: `start` creates the folders
    it needs itself, private, so there is nothing on disk to distrust.
    """
    from keysteward import family

    try:
        return family.named_path_problem(label, path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"{label}: {path}: {exc.strerror or exc}"


def _first_named_path_problem(resolution: Resolution) -> Optional[str]:
    """The first refusal among the variable-named socket, log and status paths."""
    for label, chosen in (
        ("socket", resolution.socket),
        ("log", resolution.log),
        ("status", resolution.status),
    ):
        if chosen.name is None:
            continue
        problem = _named_path_problem(label, chosen.value)
        if problem is not None:
            # The variable is named, so the operator knows which one to fix.
            return f"keysteward: {chosen.name}: {problem}"
    return None


def _rehearsal_refusal() -> Optional[str]:
    """The refusal line when a rehearsal variable of an earlier release is set.

    Ignoring it would read the real backend in a run that meant a stand-in, so
    `start` and `check` refuse; the daemon refuses the same way before any read.
    """
    from keysteward.backends.standin import old_selector_refusal

    problem = old_selector_refusal(os.environ)
    return f"keysteward: {problem}" if problem else None


def _config_failure(exc: Exception) -> str:
    """The line for a config that could not be loaded.

    A missing config is told apart from the rest only to say where an earlier
    release's config has to be copied: one `lstat` of that default path, which
    is never opened.
    """
    from keysteward import config as cfg
    from keysteward import family
    from keysteward.errors import NoConfigFile

    if isinstance(exc, NoConfigFile) and family.previous_config_exists():
        return PREVIOUS_CONFIG_LINE.format(path=os.path.abspath(cfg.config_path(None)))
    return f"keysteward: {exc}"


def _previous_config_note() -> None:
    """Print the note of `status` and `stop` when only an earlier config exists."""
    from keysteward import family

    resolution = family.resolve()
    if not os.path.lexists(resolution.config.value) and family.previous_config_exists():
        _say(PREVIOUS_CONFIG_NOTE)


def leftover_distribution() -> bool:
    """Whether the old distribution is installed beside this one, in this environment.

    Two copies in one environment import whichever comes first on the path, so
    the operator is told to give the new one its own environment.
    """
    from importlib.metadata import distributions

    seen: set[str] = set()
    for dist in distributions():
        try:
            name = dist.metadata["Name"]
        except Exception:  # a distribution that cannot be read is not evidence
            continue
        if isinstance(name, str):
            seen.add(name.lower())
    return "keysteward" in seen and "ildan-keysteward" in seen


def read_pidfile(path: str) -> Optional[Dict[str, str]]:
    """The recorded pid, start time and command line, or None when there is no file."""
    try:
        with open(path) as fh:
            lines = fh.read().splitlines()
    except OSError:
        return None
    if not lines or not lines[0].strip().isdigit():
        return None
    record = {"pid": lines[0].strip()}
    if len(lines) >= 3:
        record["started"] = lines[1]
        record["command"] = lines[2]
    if len(lines) >= 4:
        record["exe"] = lines[3]
    return record


def write_pidfile(path: str, pid: int, exe: Optional[str] = None) -> None:
    command = _ps(pid, "command") or ""
    started = _ps(pid, "lstart") or ""
    tmp = f"{path}.tmp"
    # A fresh file that is never a followed link, so a planted name cannot make
    # this write land on another file.
    _remove(tmp)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with open(os.open(tmp, flags, 0o600), "w") as out:
        out.write(f"{pid}\n{started}\n{command}\n")
        if isinstance(exe, str):
            out.write(f"{exe}\n")
    os.replace(tmp, path)


def _remove(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


# --------------------------------- start ----------------------------------


def state_dir_problem(path: str) -> Optional[str]:
    """Why the folder holding the pid file and the status file cannot be trusted, if so.

    `makedirs` leaves an existing folder as it found it, so ownership and mode
    are checked here. This is the same rule the socket folder follows in
    `Broker.acquire`: an owned folder with wider bits is made private rather
    than refused; a foreign owner is the case we cannot fix, so it is refused.
    """
    # Same rule as the socket folder: an owned folder is made private, a
    # foreign owner is the case we cannot fix.
    problem = state_dir_owner_problem(path)
    if problem is None:
        os.chmod(path, 0o700)
    return problem


def state_dir_owner_problem(path: str) -> Optional[str]:
    """The read-only half of `state_dir_problem`: refuses a foreign owner, changes nothing.

    `check` uses it so it refuses what `start` would refuse without ever
    changing a mode. A folder that does not exist yet is fine: `start` makes it.
    """
    try:
        owner = os.stat(path).st_uid
    except FileNotFoundError:
        return None
    if owner != os.getuid():
        return f"{path} must be owned by this user"
    return None


def _mark(*pairs: Tuple[Optional[float], float]) -> str:
    """The mark a line carries when a number on it is above the one that ships."""
    raised = any(value is not None and value > shipped for value, shipped in pairs)
    return " [above default]" if raised else ""


def _print_session_budgets(loaded: Config) -> None:
    """The effective session budgets and the platform log, in lines `start` and `check` share."""
    from keysteward.config import DEFAULT_LIMITS
    from keysteward.platlog import platform_present

    # A budget ships absent, so it counts as raised when it lets one pool take
    # more than the whole shipped hour.
    hour = DEFAULT_LIMITS.per_hour

    def shown(value: Optional[int]) -> str:
        return f"{value} an hour" if value is not None else "no cap"

    # With no budget configured the output is what it was before sessions existed.
    if (
        loaded.session_max_per_hour is not None
        or loaded.no_session_max_per_hour is not None
        or loaded.program_budgets
    ):
        _say(
            f"session budget: {shown(loaded.session_max_per_hour)} for each agent "
            f"session; {shown(loaded.no_session_max_per_hour)} for callers with no "
            "session"
            + _mark(
                (loaded.session_max_per_hour, hour),
                (loaded.no_session_max_per_hour, hour),
            )
        )
    for position, name in enumerate(loaded.sanctioned, start=1):
        if name in loaded.program_budgets:
            _say(
                f"  program pool p{position} ({name}): "
                f"{loaded.program_budgets[name]} an hour for callers with no session"
                + _mark((loaded.program_budgets[name], hour))
            )
    # The cap counts proxied calls too, so it is warned about only where no
    # service is proxied and the read limiter's total is the bound it meets.
    cap = loaded.session_max_per_hour
    if cap is not None and not loaded.proxies and cap > loaded.max_reads_per_hour:
        _say(
            f"session_max_per_hour {cap} is above "
            f"max_reads_per_hour {loaded.max_reads_per_hour}: the total binds first"
        )
    if not platform_present():
        _say("platform log: none")


def _print_summary(loaded: Config) -> None:
    """What will be trusted, printed before any approval is asked for.

    `start` and `check` both print this block, so an operator sees the same
    picture from either verb.
    """
    from keysteward import config as cfg
    from keysteward.ratelimit import (
        HAND_OUT_PER_HOUR,
        HOUR_CEILING,
        PER_SERVICE_PER_MINUTE,
        SERVICE_MINUTE_CEILING,
        TOTAL_PER_HOUR,
    )

    _say("sanctioned tools this start will serve:")
    for name, path in sorted(loaded.sanctioned.items()):
        _say(f"  {name}: {path}")
        _say(f"    services: {', '.join(loaded.scopes[name])}")
    get_names = list(loaded.get_services)
    proxy_names = [name for name in loaded.services if name in loaded.proxies]
    _say(
        "these services give the key to the listed program: "
        + (", ".join(get_names) if get_names else "none")
    )
    _say(
        "these services are served by proxy: "
        + (", ".join(proxy_names) if proxy_names else "none")
    )
    if cfg.PLATFORM.startswith("linux"):
        from keysteward.launcher_cmd import start_lines

        for line in start_lines(loaded.sanctioned):
            _say(line)
    # A raised limit is seen here, before the approval.
    hour_source, minute_source = loaded.read_limit_sources
    _say(
        f"limits: {loaded.max_reads_per_hour} reads an hour "
        f"({hour_source}, ceiling {HOUR_CEILING}), "
        f"{loaded.max_reads_per_service_per_minute} reads a minute per service "
        f"({minute_source}, ceiling {SERVICE_MINUTE_CEILING})"
        + _mark(
            (loaded.max_reads_per_hour, TOTAL_PER_HOUR),
            (loaded.max_reads_per_service_per_minute, PER_SERVICE_PER_MINUTE),
        )
    )
    from keysteward.ratelimit import HAND_OUT_CEILING

    _say(
        f"hand-out limit: {loaded.hand_out_max_per_hour} reads an hour per service "
        f"({loaded.hand_out_source}, ceiling {HAND_OUT_CEILING})"
        + _mark((loaded.hand_out_max_per_hour, HAND_OUT_PER_HOUR))
    )
    # A bound that cannot be reached is warned about, never refused: the three
    # keys stay independent and the smallest one wins.
    reachable = min(
        loaded.max_reads_per_hour, 60 * loaded.max_reads_per_service_per_minute
    )
    if loaded.hand_out_max_per_hour > reachable:
        if loaded.hand_out_max_per_hour > loaded.max_reads_per_hour:
            binds = (
                f"max_reads_per_hour {loaded.max_reads_per_hour}: the total binds first"
            )
        else:
            binds = (
                "60 times max_reads_per_service_per_minute "
                f"{loaded.max_reads_per_service_per_minute} ({reachable}): "
                "the minute bound binds first"
            )
        _say(f"hand_out_max_per_hour {loaded.hand_out_max_per_hour} is above {binds}")
    _print_session_budgets(loaded)
    if loaded.proxies:
        from keysteward.config import (
            DEFAULT_LIMITS,
            IDLE_CEILING,
            PROXY_CONNECTIONS_CEILING,
        )

        _say(_rate_words(loaded.limits.per_hour, loaded.limits.per_service_per_minute))
        _say(
            f"proxy connections: {loaded.limits.connections} at once "
            f"({loaded.proxy_connections_source}), "
            f"{loaded.limits.per_tool_connections} per program "
            f"({loaded.proxy_per_program_source}); max {PROXY_CONNECTIONS_CEILING}"
            + _mark(
                (loaded.limits.connections, DEFAULT_LIMITS.connections),
                (
                    loaded.limits.per_tool_connections,
                    DEFAULT_LIMITS.per_tool_connections,
                ),
            )
        )
        if loaded.limits.per_tool_connections >= loaded.limits.connections:
            _say("one program can hold every proxy connection")
        _say(
            f"proxy idle: {math.ceil(loaded.limits.idle_seconds)} seconds "
            f"({loaded.proxy_idle_source}; max {IDLE_CEILING})"
            + _mark((loaded.limits.idle_seconds, DEFAULT_LIMITS.idle_seconds))
        )


def start(version_info: Optional[Sequence[int]] = None) -> int:
    version = tuple(sys.version_info[:2] if version_info is None else version_info[:2])
    if version < MIN_PYTHON:
        found = "%d.%d" % version
        _say(f"keysteward needs Python 3.11 or later; python3 is {found}", err=True)
        return 1
    refusal = START_REFUSAL
    if _in_agent_session():
        _say(refusal, err=True)
        return 1
    from keysteward import config as cfg
    from keysteward import session
    from keysteward.errors import BrokerError

    try:
        session.verify_start()
    except session.SessionRefusal as exc:
        _say(f"{refusal} (why={exc.why})", err=True)
        return 1
    rehearsal = _rehearsal_refusal()
    if rehearsal:
        _say(rehearsal, err=True)
        return 1
    try:
        loaded = cfg.load_config(cfg.config_path(None))
    except BrokerError as exc:
        _say(_config_failure(exc), err=True)
        return 1
    if _in_agent_session(loaded.agent_env_markers):
        _say(refusal, err=True)
        return 1
    try:
        session.verify_start(getattr(loaded, "agent_programs", ()))
    except session.SessionRefusal as exc:
        _say(f"{refusal} (why={exc.why})", err=True)
        return 1
    # A path a variable named is written exactly as named, so it passes the
    # same trust walk here, before anything is written, as the config did.
    from keysteward import family

    resolution = family.resolve()
    problem = _first_named_path_problem(resolution)
    if problem:
        _say(problem, err=True)
        return 1
    _print_summary(loaded)
    paths = _paths(resolution)
    paths["socket"] = cfg.socket_path(loaded)
    # A planted variable cannot move these without the operator seeing it here.
    service: Optional[str] = None
    if cfg.PLATFORM == "darwin":
        from keysteward import mach

        service = mach.service_name(paths["socket"])
    for line in effective_path_lines(
        paths["socket"],
        paths["log"],
        paths["status"],
        path_sources(loaded.socket_override, os.environ),
        service=service,
    ):
        _say(line)
    os.makedirs(os.path.dirname(paths["log"]) or ".", exist_ok=True)
    os.makedirs(paths["state"], mode=0o700, exist_ok=True)
    problem = state_dir_problem(paths["state"])
    if problem:
        _say(problem, err=True)
        return 1
    # One start at a time. The kernel lock lasts until this process exits, by any
    # path, so nothing is left to clean up.
    import fcntl  # POSIX only; Windows starts through the service

    lock_fd = os.open(
        paths["pid"] + ".lock", os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600
    )
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        _say("another keysteward start is running", err=True)
        return 1
    running = _running_broker_pid()
    if running is not None:
        _say(
            f"keysteward is already running (pid {running}); "
            "stop it with keysteward stop",
            err=True,
        )
        return 1
    _remove(paths["pid"])
    _remove(paths["status"])
    return _launch(paths)


def _running_broker_pid() -> Optional[int]:
    listing = subprocess.run(
        ["ps", "-ww", "-eo", "pid=,command="],
        capture_output=True,
        text=True,
        check=False,
    )
    for line in listing.stdout.splitlines():
        pid, _, command = line.strip().partition(" ")
        if pid.isdigit() and int(pid) != os.getpid() and runs_daemon(command.strip()):
            return int(pid)
    return None


# Loader variables name code to load into a process before its first line runs.
# The daemon holds every key and has no use for them, and -I does not cover them.
LOADER_PREFIXES = ("LD_", "DYLD_")


def daemon_environment(environ: Mapping[str, str], ready_fd: str) -> Dict[str, str]:
    """The environment the daemon starts with: the caller's, minus loader variables."""
    kept = {
        k: v
        for k, v in environ.items()
        if not k.startswith(LOADER_PREFIXES) and k not in LIBC_MODULE_NAMES
    }
    return {**kept, "KEYSTEWARD_READY_FD": ready_fd}


def _launch(paths: Dict[str, str]) -> int:
    # -I: the daemon ignores PYTHON* variables and the user site, so nothing the
    # operator's shell exports can load other code into the key process.
    argv = [sys.executable, *STARTED_ARGV_TAIL]

    # The python.org framework build re-executes itself as its app bundle just
    # after start, so the record waits for the daemon's ready byte: by then the
    # daemon runs its own code and its command line is final.
    read_fd, write_fd = os.pipe()
    child_env = daemon_environment(os.environ, str(write_fd))

    with os.fdopen(open_log_fd(paths["log"]), "ab") as log:
        child = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=log,
            close_fds=True,
            start_new_session=True,
            pass_fds=(write_fd,),
            env=child_env,
        )
    os.close(write_fd)
    try:
        return _await_broker(paths, child, read_fd)
    finally:
        os.close(read_fd)


def _ready_answer(read_fd: int, timeout: float) -> Optional[bytes]:
    """b"." once the daemon runs its own code, b"" if it ended first, None if not yet."""
    try:
        readable, _, _ = select.select([read_fd], [], [], timeout)
        return os.read(read_fd, 1) if readable else None
    except OSError:
        return b""


def write_pidfile_record(path: str, pid: int) -> bool:
    """Record the pid, and on macOS the path the kernel reports for it.

    False, with nothing written, when macOS reports no path: a record without
    one could never be matched by a client.
    """
    exe: Optional[str] = None
    if sys.platform == "darwin":
        from keysteward.peer import darwin

        exe = darwin.executable_path(pid)
        if exe is None:
            return False
    write_pidfile(path, pid, exe=exe)
    return True


def _record_or_stop(path: str, child: "subprocess.Popen[bytes]") -> bool:
    """Record the daemon; when its program path cannot be read, stop it and say so."""
    if write_pidfile_record(path, child.pid):
        return True
    _say("keysteward could not record its program path; stopped it", err=True)
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    child.terminate()
    try:
        child.wait(timeout=STOP_WAIT_SECONDS)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()
    return False


def _await_broker(
    paths: Dict[str, str], child: "subprocess.Popen[bytes]", read_fd: int
) -> int:
    answer = _ready_answer(read_fd, READY_WAIT_SECONDS)
    if answer == b"":
        # The pipe closed with no byte: the daemon ended before its own code ran.
        try:
            child.wait(timeout=STOP_WAIT_SECONDS)
        except subprocess.TimeoutExpired:
            pass
        _say("keysteward exited before it was ready; last log lines:", err=True)
        _say(_tail(paths["log"], 5), err=True)
        return 1
    # A daemon that is slow to reach its own code is recorded now, so stop can find
    # it, and recorded again when its byte arrives, when its command line is final.
    if not _record_or_stop(paths["pid"], child):
        return 1
    ready = answer == b"."

    _say(
        "keysteward starting in the background; approve the 1Password prompt. "
        f"log: {paths['log']}"
    )
    deadline = time.monotonic() + START_WAIT_SECONDS
    while time.monotonic() < deadline:
        time.sleep(START_POLL_SECONDS)
        if not ready and _ready_answer(read_fd, 0) == b".":
            if not _record_or_stop(paths["pid"], child):
                return 1
            ready = True
        if child.poll() is not None:
            _say("keysteward exited; last log lines:", err=True)
            _say(_tail(paths["log"], 5), err=True)
            return 1
        if os.path.isfile(paths["status"]):
            # The byte comes before any status, but both can land between two polls.
            if not ready and _ready_answer(read_fd, 0) == b".":
                if not _record_or_stop(paths["pid"], child):
                    return 1
            _say(
                f"keysteward is serving (pid {child.pid}); you can close this terminal"
            )
            status()
            return 0
    _say(
        f"no status after three minutes; the broker is still running (pid {child.pid}); "
        f"check the log: {paths['log']}",
        err=True,
    )
    return 1


def _tail(path: str, lines: int) -> str:
    try:
        with open(path, errors="replace") as fh:
            return "\n".join(fh.read().splitlines()[-lines:])
    except OSError:
        return ""


# ---------------------------------- stop ----------------------------------


def stop() -> int:
    from keysteward import session
    from keysteward.errors import BrokerError

    if _in_agent_session():
        _say(
            "refusing: stopping keysteward cuts key access for every tool; "
            "the operator runs it",
            err=True,
        )
        return 1
    refusal = (
        "refusing: stopping keysteward cuts key access for every tool; "
        "the operator runs it"
    )
    try:
        session.verify_start()
    except session.SessionRefusal as exc:
        _say(f"{refusal} (why={exc.why})", err=True)
        return 1
    # A config that cannot be loaded leaves the built-in checks in force; the
    # paths and the pid file below never depend on it.
    loaded = None
    try:
        from keysteward import config as cfg

        loaded = cfg.load_config(cfg.config_path(None))
    except BrokerError:
        loaded = None
    try:
        session.verify_start(
            getattr(loaded, "agent_programs", ()) if loaded is not None else ()
        )
    except session.SessionRefusal as exc:
        _say(f"{refusal} (why={exc.why})", err=True)
        return 1
    _previous_config_note()
    paths = _paths()
    record = read_pidfile(paths["pid"])
    if record is None:
        _say("keysteward is not running")
        return 0
    pid = int(record["pid"])
    if not is_broker(pid, record):
        _say(f"pid {pid} is not a running keysteward; nothing was signalled")
        _remove(paths["pid"])
        return 0
    _say(f"stopping keysteward pid {pid}")
    os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + STOP_WAIT_SECONDS
    while time.monotonic() < deadline:
        if not process_alive(pid):
            _remove(paths["pid"])
            _say("stopped")
            return 0
        time.sleep(0.2)
    _say("still running after 15 seconds; check the log", err=True)
    return 1


# --------------------------------- status ---------------------------------


def status() -> int:
    """Exit 0 fresh, 1 stale, 2 no status file. Never prints a key."""
    code = _status_checks()
    from keysteward import config as cfg

    if cfg.PLATFORM.startswith("linux"):
        from keysteward.launcher_cmd import status_line

        _say(status_line())
    say_log_state(_paths()["log"])
    # The path lines come last, after everything status printed before.
    from keysteward import family

    resolution = family.resolve()
    for line in path_lines(resolution, _lenient_socket_choice(resolution)):
        _say(line)
    _previous_config_note()
    return code


def check() -> int:
    """The offline check: the paths and their sources, then the config, then the names.

    It never opens a socket, starts a process, reads a key or writes anything:
    every step is a read or a print, so it is safe beside a running broker.
    """
    from keysteward import config as cfg
    from keysteward import family
    from keysteward.errors import BrokerError

    # A rehearsal variable of an earlier release is refused before anything else
    # is printed, so the refusal is the one line `check` prints.
    rehearsal = _rehearsal_refusal()
    if rehearsal:
        _say(rehearsal, err=True)
        return 1
    resolution = family.resolve()
    for line in path_lines(resolution, _lenient_socket_choice(resolution)):
        _say(line)
    try:
        loaded = cfg.load_config(cfg.config_path(None))
    except BrokerError as exc:
        _say(_config_failure(exc), err=True)
        return 1
    problem = _first_named_path_problem(resolution)
    if problem:
        _say(problem, err=True)
        return 1
    problem = state_dir_owner_problem(resolution.state)
    if problem:
        _say(problem, err=True)
        return 1
    _print_summary(loaded)
    if cfg.PLATFORM == "darwin":
        # The client and the daemon derive this name from the socket path, so
        # showing it here lets the operator compare it with the one `start` prints.
        from keysteward import mach

        service = mach.service_name(cfg.socket_path(loaded))
        _say(f"  service: {service} (instance: the socket path)")
    if leftover_distribution():
        _say(LEFTOVER_WARNING)
    _say("check: ok")
    return 0


def say_log_state(log: str) -> None:
    """The rotated-file count and size, and a warning past the threshold."""
    from keysteward.rotating_log import status_lines

    for line in status_lines(log):
        _say(line)


def _status_checks() -> int:
    path = _paths()["status"]
    if not os.path.isfile(path):
        _say(HINT, err=True)
        return 2
    try:
        with open(path) as fh:
            data = json.load(fh)
        beat = float(data["beat"])
        cap_at = float(data["cap_at"])
        services = _service_names(data["services"])
        # NaN and infinity parse as JSON numbers; neither is a time.
        if not (math.isfinite(beat) and math.isfinite(cap_at)):
            raise ValueError("not a finite time")
        budget = _budget_line(data, services)
        rate_line = _proxy_rate_line(data)
        proxy_line = _proxy_connections_line(data)
        idle_line = _proxy_idle_line(data)
        hand_out_lines, proxy_names = _class_lines(data, services)
        from keysteward.session_cli import session_lines

        grant_lines = session_lines(data)
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError):
        _say("stale: the status file is unreadable")
        _say(HINT)
        return 1
    now = time.time()
    age = int(now - beat)
    if age > MAX_BEAT_AGE:
        _say(f"stale: last beat {age}s ago (limit {MAX_BEAT_AGE}s)")
        _say(HINT)
        return 1
    left = int(cap_at - now)
    if left <= 0:
        _say(f"stale: the cap passed {-left}s ago")
        _say(HINT)
        return 1
    _say(
        f"fresh: last beat {age}s ago, {left}s to the cap, serving {', '.join(services)}"
    )
    _say(budget)
    # Hand-out services first, labelled, then proxy services, each with its own
    # budget line. A broker that reports no modes prints neither group.
    for line in hand_out_lines:
        _say(line)
    if proxy_names is not None:
        _say(f"proxy services: {', '.join(proxy_names) if proxy_names else 'none'}")
    if rate_line:
        _say(rate_line)
    if proxy_line:
        _say(proxy_line)
    if idle_line:
        _say(idle_line)
    for line in grant_lines:
        _say(line)
    return 0


def _service_names(value: object) -> List[str]:
    """Names from the status file, which a user can write: each must be a plain name."""
    from keysteward.config import SERVICE_NAME

    if not isinstance(value, list):
        raise ValueError("services is not a list")
    for name in value:
        if not isinstance(name, str) or not SERVICE_NAME.fullmatch(name):
            raise ValueError("not a service name")
    return list(value)


def _count(value: object, low: int, high: int) -> int:
    """A whole number in range. A bool, a float and NaN are not."""
    if type(value) is not int or not low <= value <= high:
        raise ValueError("not a count in range")
    return value


def _budget_line(data: Dict[str, object], services: List[str]) -> str:
    """The `budget:` line, or the not-reported line for a broker without the fields.

    Some of the three fields and not all, or any field out of range, is a file
    that cannot be trusted and raises ValueError.
    """
    from keysteward.ratelimit import HOUR_CEILING, SERVICE_MINUTE_CEILING

    fields = ("limits", "hour_used", "minute_used")
    present = [name in data for name in fields]
    if not any(present):
        return "budget: not reported by this broker version"
    if not all(present):
        raise ValueError("some budget fields are missing")
    limits, used, by_service = data["limits"], data["hour_used"], data["minute_used"]
    if not isinstance(limits, dict) or set(limits) != {"hour", "service_minute"}:
        raise ValueError("limits is not the two bounds")
    hour_limit = _count(limits["hour"], 1, HOUR_CEILING)
    minute_limit = _count(limits["service_minute"], 1, SERVICE_MINUTE_CEILING)
    hour_used = _count(used, 0, hour_limit)
    if not isinstance(by_service, dict):
        raise ValueError("minute_used is not a table")
    for name, count in by_service.items():
        if name not in services:
            raise ValueError("a service in minute_used is not served")
        _count(count, 0, minute_limit)
    line = f"budget: {hour_used} of {hour_limit} reads used in the last hour, "
    line += f"{hour_limit - hour_used} left"
    busy = [
        f"{name} {by_service[name]} of {minute_limit}"
        for name in sorted(by_service)
        if by_service[name]
    ]
    if busy:
        line += f"; per service last minute: {', '.join(busy)}"
    return line + " (as of the last beat)"


def _class_lines(
    data: Dict[str, object], services: List[str]
) -> Tuple[List[str], Optional[List[str]]]:
    """The hand-out group's lines and the proxy group's names, from the status file.

    ([], None) when the broker reported neither field. One field without the
    other, a name that is not served or is in both groups, a bound out of range, an
    unknown source or a count past the bound is a file that cannot be trusted and
    raises ValueError, like the budget fields.
    """
    from keysteward.ratelimit import HAND_OUT_CEILING

    present = ["modes" in data, "hand_out" in data]
    if not any(present):
        return [], None
    if not all(present):
        raise ValueError("modes and hand_out go together")
    modes, hand = data["modes"], data["hand_out"]
    if not isinstance(modes, dict) or set(modes) != {"hand_out", "proxy"}:
        raise ValueError("modes is not the two groups")
    groups: Dict[str, List[str]] = {}
    for key in ("hand_out", "proxy"):
        names = _service_names(modes[key])
        if len(set(names)) != len(names):
            raise ValueError("a service is listed twice in a group")
        if any(name not in services for name in names):
            raise ValueError("a grouped service is not served")
        groups[key] = names
    if set(groups["hand_out"]) & set(groups["proxy"]):
        raise ValueError("a service is in both groups")
    if set(groups["hand_out"]) | set(groups["proxy"]) != set(services):
        raise ValueError("a served service is in neither group")
    if not isinstance(hand, dict) or set(hand) != {"limit", "source", "used"}:
        raise ValueError("hand_out is not a limit, a source and the counts")
    limit = _count(hand["limit"], 1, HAND_OUT_CEILING)
    source = hand["source"]
    if source not in ("default", "config"):
        raise ValueError("hand_out has an unknown source")
    used = hand["used"]
    if not isinstance(used, dict):
        raise ValueError("hand_out used is not a table")
    for name, count in used.items():
        if name not in groups["hand_out"]:
            raise ValueError("a service in hand_out used is not a hand-out service")
        _count(count, 0, limit)
    spent = ", ".join(f"{name} {used[name]}" for name in sorted(used) if used[name])
    return (
        [
            "hand-out services: "
            + (", ".join(groups["hand_out"]) if groups["hand_out"] else "none"),
            f"hand-out budget: {limit} reads an hour per service "
            f"({source}, ceiling {HAND_OUT_CEILING}); used: {spent or 'none'} "
            "(as of the last beat)",
        ],
        groups["proxy"],
    )


def _rate_words(hour: int, minute: int) -> str:
    """The proxy rate, in the one line `start`, `check` and `status` share."""
    from keysteward.config import (
        DEFAULT_LIMITS,
        PROXY_CEILING_PER_HOUR,
        PROXY_CEILING_PER_MINUTE,
    )

    return (
        f"proxy rate: {hour} calls an hour, {minute} a minute per service; "
        f"max {PROXY_CEILING_PER_HOUR} and {PROXY_CEILING_PER_MINUTE}"
        + _mark(
            (hour, DEFAULT_LIMITS.per_hour),
            (minute, DEFAULT_LIMITS.per_service_per_minute),
        )
    )


def _proxy_rate_line(data: Dict[str, object]) -> Optional[str]:
    """The proxy rate line, or None when the broker did not report one.

    A field of the wrong shape or a number out of range is a file that cannot be
    trusted and raises ValueError, like the budget fields.
    """
    from keysteward.config import PROXY_CEILING_PER_HOUR, PROXY_CEILING_PER_MINUTE

    if "proxy_rate" not in data:
        return None
    field = data["proxy_rate"]
    if not isinstance(field, dict) or set(field) != {"hour", "service_minute"}:
        raise ValueError("proxy_rate is not the two bounds")
    # A `[limits]` table may lower either to any whole number above 0.
    return _rate_words(
        _count(field["hour"], 1, PROXY_CEILING_PER_HOUR),
        _count(field["service_minute"], 1, PROXY_CEILING_PER_MINUTE),
    )


def _proxy_connections_line(data: Dict[str, object]) -> Optional[str]:
    """The proxy connections line, or None when the broker did not report one.

    A field of the wrong shape, a count out of range or an unknown source is a
    file that cannot be trusted and raises ValueError, like the budget fields.
    """
    from keysteward.config import PROXY_CONNECTIONS_CEILING

    if "proxy_connections" not in data:
        return None
    field = data["proxy_connections"]
    # A broker older than the per-program setting reports no `per_program`.
    shape = {"limit", "source"}
    if not isinstance(field, dict) or set(field) not in (
        shape,
        shape | {"per_program"},
    ):
        raise ValueError("proxy_connections is not a limit and a source")
    limit = _count(field["limit"], 1, PROXY_CONNECTIONS_CEILING)
    source = field["source"]
    if source not in ("default", "config"):
        raise ValueError("proxy_connections has an unknown source")
    ceiling = PROXY_CONNECTIONS_CEILING
    if "per_program" not in field:
        return f"proxy connections: {limit} at once ({source}, max {ceiling})"
    share = field["per_program"]
    if not isinstance(share, dict) or set(share) != shape:
        raise ValueError("per_program is not a limit and a source")
    per_program = _count(share["limit"], 1, PROXY_CONNECTIONS_CEILING)
    share_source = share["source"]
    if share_source not in ("default", "config"):
        raise ValueError("per_program has an unknown source")
    return (
        f"proxy connections: {limit} at once ({source}), "
        f"{per_program} per program ({share_source}); max {ceiling}"
    )


def _proxy_idle_line(data: Dict[str, object]) -> Optional[str]:
    """The proxy idle line, or None when the broker did not report one.

    A field of the wrong shape, a number out of range or an unknown source is a
    file that cannot be trusted and raises ValueError, like the budget fields.
    """
    from keysteward.config import IDLE_CEILING

    if "proxy_idle" not in data:
        return None
    field = data["proxy_idle"]
    if not isinstance(field, dict) or set(field) != {"limit", "source"}:
        raise ValueError("proxy_idle is not a limit and a source")
    limit = _count(field["limit"], 1, IDLE_CEILING)
    source = field["source"]
    if source not in ("default", "config"):
        raise ValueError("proxy_idle has an unknown source")
    return f"proxy idle: {limit} seconds ({source}; max {IDLE_CEILING})"


# ------------------------------ entry points ------------------------------


def main(argv: Optional[List[str]] = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    usage = (
        "usage: keysteward {start|stop|status|check|get <SERVICE>|"
        "request <SERVICE> <METHOD> <PATH>}"
    )
    from keysteward import config as cfg

    windows = cfg.PLATFORM == "win32"
    if windows:
        from keysteward import cli_windows

        usage, extended = cli_windows.USAGE, cli_windows.HELP
    else:
        extended = HELP + (LINUX_HELP if cfg.PLATFORM.startswith("linux") else "")
    if not args:
        _say(usage, err=True)
        return 2
    if args in (["--help"], ["-h"]):
        _say(usage + "\n" + CATEGORY + "\n" + extended)
        return 0
    if args == ["--contract-version"]:
        _say(str(CONTRACT_VERSION))
        return 0
    verb, rest = args[0], args[1:]
    if verb == "get":
        from keysteward.client import main as get

        return get(rest, prog="keysteward get")
    if verb == "launcher" and cfg.PLATFORM.startswith("linux"):
        from keysteward.launcher_cmd import run as launcher

        return launcher(rest)
    if verb == "request" and not windows:
        from keysteward.client_request import main as request_main

        return request_main(rest, prog="keysteward request")
    # No daemon runs without a person at kickoff on macOS and Linux, so there
    # is no service to install there.
    if verb == "service" and not windows:
        _say("keysteward: service is available on Windows only", err=True)
        return 2
    if verb == "add":
        from keysteward.keyadd import run as add

        return add(rest)
    if windows:
        handled = cli_windows.run(verb, rest)
        if handled is not None:
            return handled
    if verb == "start" and not rest:
        return start()
    if verb == "stop" and not rest:
        return stop()
    if verb == "status" and not rest:
        return status()
    # `check` is a macOS and Linux verb; on Windows it falls through to the
    # usage refusal, as the other unimplemented verbs do.
    if verb == "check" and not windows and not rest:
        return check()
    if verb == "cut-session" and not windows:
        from keysteward.session_cli import cut_session

        return cut_session(rest)
    _say(usage, err=True)
    return 2
