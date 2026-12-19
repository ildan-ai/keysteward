"""`keysteward add`: one command adds one key, and `--restart` applies it.

The command edits the text of the config (never a rewrite), checks the result
with the loader before anything is written, keeps three previous copies, and
with `--restart` runs the existing `stop` and `start`. It adds no way into the
running service: the restart is made of the verbs an agent session is already
refused. It reads nothing from the password manager and never sees a key.
"""

from __future__ import annotations

import contextlib
import copy
import difflib
import io
import os
import stat
import sys
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from keysteward import tomledit
from keysteward.errors import BrokerError

USAGE = (
    "usage: keysteward add SERVICE --for PROGRAM [--for PROGRAM]... "
    "(--hand-out | --host HOST --header NAME [--port N] [--value-format FORMAT] "
    "[--pass-header NAME]...) [--restart]\n"
    "       keysteward add --undo [--restart]"
)
WINDOWS_LINE = (
    "keysteward: add is not available on Windows yet; edit the config and "
    "restart the service"
)
REFUSAL = (
    "refusing: adding a key edits the config the service trusts; the operator runs it"
)
COPIES = 3
# Exit codes of `add`. They are operator-side and are not in the frozen contract.
USAGE_CODE = 2
UNAVAILABLE = 15
SHAPE = 16
CHECK_FAILED = 17
NOT_APPLIED = 18
STILL_RUNNING_LINE = (
    "the change is saved and the stop did not finish; keysteward is still "
    "running without the new key"
)
DOWN_LINE = (
    "the service is down; the previous config is saved; run: "
    "keysteward add --undo --restart"
)
DOWN_AFTER_UNDO_LINE = (
    "the service is down; the config was put back; run keysteward start "
    "once the cause is fixed"
)
DEFAULT_VALUE_FORMAT = "{key}"


@dataclass(frozen=True)
class Request:
    """What the operator asked for, after the arguments are read."""

    service: str
    programs: Tuple[str, ...]
    hand_out: bool
    host: Optional[str] = None
    header: Optional[str] = None
    port: Optional[int] = None
    value_format: str = DEFAULT_VALUE_FORMAT
    pass_headers: Tuple[str, ...] = ()
    restart: bool = False

    def table(self) -> Dict[str, Any]:
        """The `[proxy.<service>]` table, in the order it is written."""
        fields: Dict[str, Any] = {"host": self.host}
        if self.port is not None:
            fields["port"] = self.port
        fields["header"] = self.header
        fields["value_format"] = self.value_format
        if self.pass_headers:
            fields["pass_headers"] = list(self.pass_headers)
        return fields


def edit_text(text: str, request: Request) -> str:
    """The config text with the service, its mode entry and the program lists added."""
    new = tomledit.append_to_array(text, "", "services", request.service)
    if request.hand_out:
        new = tomledit.add_get_services(new, request.service)
    else:
        new = tomledit.add_proxy_table(
            new, request.service, list(request.table().items())
        )
    for program in request.programs:
        new = tomledit.append_to_array(
            new, f"sanctioned.{program}", "services", request.service
        )
    return new


def _quiet(call: Callable[[], int]) -> int:
    """The result of a verb whose printing the sequence does not want."""
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        return call()


def _really_stopped(socket: str) -> bool:
    from keysteward import cli

    return (
        cli.read_pidfile(cli._paths()["pid"]) is None
        and not os.path.exists(socket)
        and cli._running_broker_pid() is None
    )


@dataclass
class Deps:
    """The verbs and hooks the command calls; tests replace them, nothing else does."""

    status: Callable[[], int] = field(default=lambda: _quiet(_cli_status))
    stop: Callable[[], int] = field(default=lambda: _cli_stop())
    start: Callable[[], int] = field(default=lambda: _cli_start())
    stopped: Callable[[str], bool] = field(default=_really_stopped)
    edit: Callable[[str, Request], str] = field(default=edit_text)
    # Called at each named point of the write, so a test can fail there.
    fault: Callable[[str], None] = field(default=lambda point: None)


def _cli_status() -> int:
    from keysteward import cli

    return cli.status()


def _cli_stop() -> int:
    from keysteward import cli

    return cli.stop()


def _cli_start() -> int:
    from keysteward import cli

    return cli.start()


def _say(text: str, *, err: bool = False) -> None:
    from keysteward import cli

    cli._say(text, err=err)


def _refuse(text: str, code: int = 1) -> int:
    _say(f"keysteward add: {text}", err=True)
    return code


# ------------------------------ the arguments -------------------------------


def parse_args(
    args: Sequence[str],
) -> Optional[Tuple[Optional[Request], bool, bool]]:
    """(the request, undo, restart) or None for a usage error.

    The mode is never defaulted: a proxy table or `--hand-out`, one of the two.
    """
    values: Dict[str, List[str]] = {
        "--for": [],
        "--host": [],
        "--header": [],
        "--port": [],
        "--value-format": [],
        "--pass-header": [],
    }
    flags = set()
    positional: List[str] = []
    items = list(args)
    while items:
        item = items.pop(0)
        if item in values:
            if not items:
                return None
            values[item].append(items.pop(0))
        elif item in ("--hand-out", "--restart", "--undo"):
            if item in flags:
                return None
            flags.add(item)
        elif item.startswith("-"):
            return None
        else:
            positional.append(item)
    if "--undo" in flags:
        used = [k for k, v in values.items() if v] + sorted(
            flags - {"--undo", "--restart"}
        )
        if positional or used:
            return None
        return None, True, "--restart" in flags
    if len(positional) != 1 or not values["--for"]:
        return None
    programs = values["--for"]
    if len(set(programs)) != len(programs):
        return None
    for single in ("--host", "--header", "--port", "--value-format"):
        if len(values[single]) > 1:
            return None
    hand_out = "--hand-out" in flags
    proxy_flags = any(values[k] for k in values if k not in ("--for",))
    if hand_out == (values["--host"] != [] or values["--header"] != []):
        return None
    if hand_out and proxy_flags:
        return None
    port: Optional[int] = None
    if values["--port"]:
        text = values["--port"][0]
        # At most five digits is checked first: int() refuses a very long string.
        if not (text.isascii() and text.isdigit() and len(text) <= 5):
            return None
        if not 1 <= int(text) <= 65535:
            return None
        port = int(text)
    if not hand_out and (not values["--host"] or not values["--header"]):
        return None
    return (
        Request(
            service=positional[0],
            programs=tuple(programs),
            hand_out=hand_out,
            host=values["--host"][0] if values["--host"] else None,
            header=values["--header"][0] if values["--header"] else None,
            port=port,
            value_format=(values["--value-format"] or [DEFAULT_VALUE_FORMAT])[0],
            pass_headers=tuple(values["--pass-header"]),
            restart="--restart" in flags,
        ),
        False,
        "--restart" in flags,
    )


# --------------------------- reading and writing ----------------------------


FS_IMMUTABLE_FL = 0x10


def _linux_immutable(path: str) -> bool:
    """True when the file carries the Linux immutable attribute (`chattr +i`).

    A filesystem that cannot report attributes answers not immutable; the
    rename then fails with its own error and the config is left as it was.
    """
    if not sys.platform.startswith("linux"):
        return False
    import fcntl
    import struct

    size = struct.calcsize("l")
    # _IOR('f', 1, long): the request that reads a file's attribute flags.
    request = (2 << 30) | (size << 16) | (ord("f") << 8) | 1
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return False
    try:
        flags = struct.unpack("l", fcntl.ioctl(fd, request, bytes(size)))[0]
    except OSError:
        return False
    finally:
        os.close(fd)
    return bool(flags & FS_IMMUTABLE_FL)


def _write_problem(path: str) -> Optional[str]:
    """Why the config cannot be replaced, found before anything is changed."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"cannot read {path}: {exc.strerror}"
    if stat.S_ISLNK(info.st_mode):
        return (
            f"{path} is a symbolic link; add replaces the file and will not "
            "replace a link"
        )
    immutable = getattr(stat, "UF_IMMUTABLE", 0) | getattr(stat, "SF_IMMUTABLE", 0)
    if getattr(info, "st_flags", 0) & immutable or _linux_immutable(path):
        return (
            f"{path} is locked with the immutable flag; unlock it, then run add "
            "again. Nothing was changed"
        )
    folder = os.path.dirname(os.path.abspath(path))
    if not os.access(folder, os.W_OK | os.X_OK):
        return f"{folder} is not writable; nothing was changed"
    return None


def _trusted_real(path: str) -> str:
    """The real path of a config the loader's trust walk accepts; no content is read."""
    from keysteward.errors import NoConfigFile
    from keysteward.trust import check_trusted_path

    shown = os.path.abspath(path)
    try:
        real = check_trusted_path(path, os.getuid(), "the config")
        if os.lstat(real).st_uid != os.getuid():
            raise BrokerError("the config must be owned by this user")
    except FileNotFoundError:
        raise NoConfigFile(f"no config file at {shown}") from None
    except OSError as exc:
        raise BrokerError(f"cannot read config {shown}: {exc.strerror}") from None
    return real


def _read_trusted(path: str) -> Tuple[str, bytes]:
    """The real path and the bytes of a file the loader's trust walk accepts."""
    from keysteward.errors import NoConfigFile

    shown = os.path.abspath(path)
    real = _trusted_real(path)
    try:
        fd = os.open(real, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise BrokerError(f"cannot read config {shown}: not a regular file")
            from keysteward import config as cfg

            data = os.read(fd, cfg.MAX_CONFIG_BYTES + 1)
            while len(data) <= cfg.MAX_CONFIG_BYTES:
                more = os.read(fd, cfg.MAX_CONFIG_BYTES + 1 - len(data))
                if not more:
                    break
                data += more
        finally:
            os.close(fd)
    except FileNotFoundError:
        raise NoConfigFile(f"no config file at {shown}") from None
    except OSError as exc:
        raise BrokerError(f"cannot read config {shown}: {exc.strerror}") from None
    return real, data


def _temp_file(folder: str, data: bytes, mode: int, label: str, deps: Deps) -> str:
    """A new file in the config's folder with `data` on disk, never a followed name."""
    path = os.path.join(folder, f".config.{label}.{os.getpid()}.tmp")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, mode)
        deps.fault(f"{label}-created")
        _write_all(fd, data)
        deps.fault(f"{label}-written")
        os.fsync(fd)
        deps.fault(f"{label}-synced")
    except BaseException:
        os.close(fd)
        _unlink(path)
        raise
    os.close(fd)
    return path


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def _unlink(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def _fsync_folder(folder: str) -> None:
    fd = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _slot(real: str, number: int) -> str:
    return f"{real}.previous.{number}"


def _shift_copies(real: str) -> None:
    """Move each copy one slot older, oldest first; a missing slot is a gap, not an error."""
    for number in range(COPIES - 1, 0, -1):
        if os.path.lexists(_slot(real, number)):
            os.replace(_slot(real, number), _slot(real, number + 1))


def write_new(real: str, old: bytes, new: bytes, deps: Deps) -> None:
    """Put `new` over the config and keep `old` as the newest previous copy.

    Both new files are complete on disk before any copy moves, so a failure to
    write or a full disk happens before the config or a copy has changed.
    """
    folder = os.path.dirname(real)
    mode = stat.S_IMODE(os.lstat(real).st_mode)
    made: List[str] = []
    try:
        made.append(_temp_file(folder, new, mode, "new", deps))
        made.append(_temp_file(folder, old, mode, "copy", deps))
        with open(real, "rb") as fh:
            if fh.read(len(old) + 1) != old:
                raise BrokerError("the config changed while add was running")
        _shift_copies(real)
        deps.fault("shifted")
        os.replace(made[1], _slot(real, 1))
        deps.fault("copy-placed")
        os.replace(made[0], real)
    finally:
        for leftover in made:
            _unlink(leftover)
    _sync_after_rename(folder, deps)


class Unsynced(BrokerError):
    """The rename happened and the folder could not be synced: the new file is in place."""


def _sync_after_rename(folder: str, deps: Deps) -> None:
    try:
        deps.fault("renamed")
        _fsync_folder(folder)
    except OSError as exc:
        raise Unsynced(_why(exc)) from None


def _replace_only(real: str, data: bytes, deps: Deps) -> None:
    """Put `data` over the config atomically and record nothing (the undo's write)."""
    folder = os.path.dirname(real)
    mode = stat.S_IMODE(os.lstat(real).st_mode)
    temp = _temp_file(folder, data, mode, "undo", deps)
    try:
        os.replace(temp, real)
    finally:
        _unlink(temp)
    _sync_after_rename(folder, deps)


# --------------------------------- the lock ---------------------------------


def _take_lock(real: str) -> Optional[int]:
    import fcntl  # POSIX only: the Windows refusal comes before this is reached

    try:
        fd = os.open(
            real + ".lock",
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_APPEND,
            0o600,
        )
    except OSError as exc:
        raise BrokerError(f"cannot open the lock file: {_why(exc)}") from None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


# --------------------------------- the checks -------------------------------


def _session_refusal(
    markers: Sequence[str] = (), programs: Sequence[str] = ()
) -> Optional[str]:
    from keysteward import cli, session

    if cli._in_agent_session(markers):
        return REFUSAL
    try:
        session.verify_start(tuple(programs))
    except session.SessionRefusal as exc:
        return f"{REFUSAL} (why={exc.why})"
    return None


def _by_hand(request: Request, reason: str) -> int:
    """The refusal of a shape: the exact lines to add, and where, so nothing is lost."""
    _say(
        f"keysteward add: {reason}; nothing was written. Make these edits by "
        "hand, then run keysteward check:",
        err=True,
    )
    quoted = f'"{request.service}"'
    _say(f"  in the services list at the top, add the name {quoted}", err=True)
    if request.hand_out:
        _say(
            f"  in get_services (make the list if there is none), add {quoted}",
            err=True,
        )
    else:
        for line in tomledit.table_lines(
            request.service, list(request.table().items())
        ):
            _say(f"  new table, after the last [proxy.*] table: {line}", err=True)
    for program in request.programs:
        _say(f"  in [sanctioned.{program}] services, add {quoted}", err=True)
    return SHAPE


def _expected_raw(old: Dict[str, Any], request: Request) -> Dict[str, Any]:
    """The parsed config an add of exactly this request must produce."""
    want = copy.deepcopy(old)
    want["services"].append(request.service)
    if request.hand_out:
        want.setdefault("get_services", []).append(request.service)
    else:
        want.setdefault("proxy", {})[request.service] = request.table()
    for program in request.programs:
        want["sanctioned"][program]["services"].append(request.service)
    return want


def _precheck(old: Any, request: Request) -> Optional[str]:
    """The refusals that need only the loaded config, in the order of the amendment."""
    from keysteward import config as cfg

    name = request.service
    if not cfg.SERVICE_NAME.fullmatch(name):
        return (
            f"{name!r} is outside the service name pattern {cfg.SERVICE_NAME.pattern}"
        )
    if name in old.services or name in old.get_services or name in old.proxies:
        return (
            f"{name} is already configured; add never changes an existing service "
            "(edit the config by hand for that)"
        )
    if len(old.services) + 1 > cfg.MAX_SERVICES:
        return f"the config already holds {cfg.MAX_SERVICES} services, the most there can be"
    for program in request.programs:
        if program not in old.sanctioned:
            return (
                f"{program} is not in [sanctioned]; add never adds a program "
                "(edit the config by hand for that)"
            )
        if len(old.scopes[program]) + 1 > cfg.MAX_SERVICES:
            return (
                f"{program} already lists {cfg.MAX_SERVICES} services, the most it can"
            )
    if not request.hand_out:
        try:
            cfg._proxy_service(name, request.table())
        except BrokerError as exc:
            return str(exc)
    return None


def _show(request: Request, vault: str, old: str, new: str, real: str) -> None:
    """What will be written, before the password manager's prompt and after the fact."""
    for line in difflib.unified_diff(
        old.splitlines(),
        new.splitlines(),
        fromfile=f"{real} (now)",
        tofile=f"{real} (after add)",
        lineterm="",
        n=0,
    ):
        _say(line)
    who = " and ".join(request.programs)
    if request.hand_out:
        _say(f"{who} will be handed the key in item {request.service} in vault {vault}")
    else:
        _say(
            f"{who} will be able to call {request.host} with the key from item "
            f"{request.service} in vault {vault}"
        )
    _say(f"the approval will read: op://{vault}/{request.service}/credential")


# -------------------------------- the restart -------------------------------


def restart(deps: Deps, socket: str, *, after_undo: bool) -> int:
    """Stop, then start, with the checks between; never a second daemon, never a kill."""
    if deps.status() != 2:
        if deps.stop() != 0:
            _say(f"keysteward add: {STILL_RUNNING_LINE}", err=True)
            return NOT_APPLIED
        # A fresh beat means a daemon still answers. A stale one is the file a
        # crashed daemon leaves, so the pid file, the socket and the process
        # list decide, and `start` clears the stale file itself.
        if deps.status() == 0 or not deps.stopped(socket):
            _say(f"keysteward add: {STILL_RUNNING_LINE}", err=True)
            return NOT_APPLIED
    if deps.start() != 0:
        _say(
            f"keysteward add: {DOWN_AFTER_UNDO_LINE if after_undo else DOWN_LINE}",
            err=True,
        )
        return NOT_APPLIED
    if deps.status() != 0:
        _say(
            f"keysteward add: the service started and does not report fresh; "
            f"{DOWN_AFTER_UNDO_LINE if after_undo else DOWN_LINE}",
            err=True,
        )
        return NOT_APPLIED
    return 0


# ------------------------------------ add -----------------------------------


def _load(real: str, data: bytes) -> Tuple[Dict[str, Any], Any]:
    from keysteward import config as cfg

    raw = cfg.parse_config_bytes(data, real)
    return raw, cfg.config_from_raw(raw)


def _add(request: Request, deps: Deps, path: str, real: str, data: bytes) -> int:
    from keysteward import config as cfg

    try:
        old_raw, old = _load(real, data)
    except BrokerError as exc:
        return _refuse(str(exc))
    reason = _session_refusal(old.agent_env_markers, old.agent_programs)
    if reason:
        return _refuse(reason)
    problem = _precheck(old, request)
    if problem:
        return _refuse(problem)
    old_text = data.decode("utf-8")
    try:
        new_text = deps.edit(old_text, request)
    except tomledit.ShapeRefused as exc:
        return _by_hand(request, f"this config has a shape add will not edit ({exc})")
    new_bytes = new_text.encode("utf-8")
    try:
        new_raw = cfg.parse_config_bytes(new_bytes, real)
    except BrokerError:
        new_raw = None
    if new_raw is None or new_raw != _expected_raw(old_raw, request):
        return _refuse(
            "the edited text is not the change that was asked for; nothing was written",
            CHECK_FAILED,
        )
    try:
        new = cfg.config_from_raw(new_raw)
    except BrokerError as exc:
        return _refuse(
            f"the config would not start with this change: {exc}; nothing was written"
        )
    reason = _session_refusal(new.agent_env_markers, new.agent_programs)
    if reason:
        return _refuse(reason)
    _show(request, old.vault, old_text, new_text, real)
    try:
        write_new(real, data, new_bytes, deps)
    except Unsynced as exc:
        return _refuse(
            f"the new config is in place and the folder could not be synced ({exc}); "
            "to take it back run: keysteward add --undo"
        )
    except (OSError, BrokerError) as exc:
        _say(f"keysteward add: the config was not changed ({_why(exc)})", err=True)
        return 1
    try:
        _, written = _read_trusted(path)
    except BrokerError:
        written = b""
    if written != new_bytes:
        return _refuse(
            "the file on disk is not what was written; run: keysteward add --undo"
        )
    if not request.restart:
        _say(
            f"{request.service} is saved in the config; it takes effect at the next "
            "start, and status shows nothing new until then"
        )
        return 0
    _say(f"{request.service} is saved; restarting to apply it")
    code = restart(deps, cfg.socket_path(new), after_undo=False)
    if code == 0:
        _say(f"{request.service} is now served")
    return code


def _why(exc: BaseException) -> str:
    return exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)


# ----------------------------------- undo -----------------------------------


def _renumber(real: str) -> None:
    """Close the gaps in the copies, lowest slot first: each target is free."""
    kept = [
        number
        for number in range(1, COPIES + 1)
        if os.path.lexists(_slot(real, number))
    ]
    for new_number, number in enumerate(kept, start=1):
        if new_number != number:
            os.replace(_slot(real, number), _slot(real, new_number))
    _fsync_folder(os.path.dirname(real))


def _undo(restart_after: bool, deps: Deps, path: str, real: str, data: bytes) -> int:
    from keysteward import config as cfg

    try:
        _, old = _load(real, data)
    except BrokerError:
        old = None
    reason = _session_refusal(
        old.agent_env_markers if old else (), old.agent_programs if old else ()
    )
    if reason:
        return _refuse(reason)
    present: List[Tuple[int, bytes]] = []
    for number in range(1, COPIES + 1):
        copy_path = _slot(real, number)
        if not os.path.lexists(copy_path):
            continue
        try:
            present.append((number, _read_trusted(copy_path)[1]))
        except BrokerError as exc:
            return _refuse(f"previous copy {number}: {exc}")
    same = [number for number, body in present if body == data]
    differ = [(number, body) for number, body in present if body != data]
    if not differ:
        return _refuse(
            "no earlier config differs from the current one; nothing to undo"
        )
    chosen, body = differ[0]
    try:
        _, restored = _load(real, body)
    except BrokerError as exc:
        return _refuse(f"the previous copy would not start: {exc}; nothing was changed")
    reason = _session_refusal(restored.agent_env_markers, restored.agent_programs)
    if reason:
        return _refuse(reason)
    before = set(old.services) if old else set()
    after = set(restored.services)
    _say(
        "restoring the previous config; services removed: "
        f"{', '.join(sorted(before - after)) or 'none'}; added back: "
        f"{', '.join(sorted(after - before)) or 'none'}"
    )
    for number in same:
        try:
            os.unlink(_slot(real, number))
        except OSError as exc:
            return _refuse(
                f"copy {number} equals the config and could not be removed "
                f"({_why(exc)}); nothing was changed"
            )
    try:
        _replace_only(real, body, deps)
    except Unsynced as exc:
        return _refuse(
            f"the previous config is in place and the folder could not be synced ({exc})"
        )
    except (OSError, BrokerError) as exc:
        _say(f"keysteward add: the config was not changed ({_why(exc)})", err=True)
        return 1
    try:
        os.unlink(_slot(real, chosen))
    except OSError as exc:
        _say(
            f"keysteward add: the previous config is back, and the copy it came from "
            f"could not be removed ({_why(exc)})",
            err=True,
        )
        return 1
    try:
        _renumber(real)
    except OSError as exc:
        # The config is already back; a gap in the copies is tolerated by the
        # next undo, so this is a warning and not a reason to start nothing.
        _say(
            f"keysteward add: the copies could not be renumbered ({_why(exc)}); "
            "the previous config is back",
            err=True,
        )
        return 1
    if not restart_after:
        _say("the previous config is back; it takes effect at the next start")
        return 0
    code = restart(deps, cfg.socket_path(restored), after_undo=True)
    if code == 0:
        _say("the previous config is back and served")
    return code


# --------------------------------- the verb ---------------------------------


def run(args: Sequence[str], deps: Optional[Deps] = None) -> int:
    """`keysteward add`: the exit codes are listed in the module header of the contract."""
    from keysteward import config as cfg

    if cfg.PLATFORM == "win32":
        _say(WINDOWS_LINE, err=True)
        return UNAVAILABLE
    deps = deps or Deps()
    parsed = parse_args(args)
    if parsed is None:
        _say(USAGE, err=True)
        return USAGE_CODE
    request, undo, restart_after = parsed
    reason = _session_refusal()
    if reason:
        return _refuse(reason)
    path = cfg.config_path(None)
    problem = _write_problem(path)
    if problem:
        return _refuse(problem)
    try:
        real = _trusted_real(path)
    except BrokerError as exc:
        return _refuse(str(exc))
    try:
        lock = _take_lock(real)
    except BrokerError as exc:
        return _refuse(str(exc))
    if lock is None:
        return _refuse("another add is running; try again when it ends")
    try:
        try:
            held, data = _read_trusted(path)
        except BrokerError as exc:
            return _refuse(str(exc))
        if held != real:
            return _refuse("the config path changed while add was starting")
        real = held
        if undo:
            return _undo(restart_after, deps, path, real, data)
        assert request is not None
        return _add(request, deps, path, real, data)
    finally:
        os.close(lock)
