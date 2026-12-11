"""The Windows service host and its installer.

The service `keysteward` runs as the virtual account `NT SERVICE\\keysteward`, an
account the user is not and the service control manager creates. It is started
with the interpreter in isolated mode (`-I`) and a fixed path, so `PYTHONPATH`, the
user site and a planted `sitecustomize` are ignored. Installing it is the
operator's act, run elevated.
"""

from __future__ import annotations

import ntpath
import os
import shutil
import sys
import sysconfig
import time
from typing import Callable, List, Mapping, Optional, Sequence, Tuple

from keysteward import config as cfg
from keysteward.audit import beat_writer, make_elapsed
from keysteward.backends.onepassword import read_keys
from keysteward.backends.standin import load_stand_in, stand_in_value
from keysteward.errors import BrokerError
from keysteward.harden import harden_windows
from keysteward.peer.windows import RefuseAll, WindowsPeerVerifier
from keysteward.proxy import (
    Connector,
    ProxyHandler,
    Resolver,
    https_connector,
    system_resolver,
)
from keysteward.rotating_log import RotatingLog
from keysteward.runners import make_op_checker
from keysteward.server_windows import AuditSink, WindowsServer
from keysteward.table import KeyTable
from keysteward.trust import check_trusted_path_windows
from keysteward.winapi import (
    SID_ADMINISTRATORS,
    SID_SYSTEM,
    WINDOWS_SERVICE,
    Win32,
    real_win32,
    service_sid,
)

ACCOUNT = f"NT SERVICE\\{WINDOWS_SERVICE}"
ENTRY_FILE = "keysteward.exe"
IMPERSONATION_PRIVILEGE = "SeImpersonatePrivilege"
INSTALL_WAIT_SECONDS = 30
STAND_IN_ENV = "KEYSTEWARD_STAND_IN_VALUE"
NOT_MEASURED = (
    "Windows serves nobody until the peer check and the proxy have been measured "
    "on a real Windows machine"
)


def entry_paths() -> Tuple[str, ...]:
    """The installed `keysteward` entry: the only program that may load or stop."""
    return (ntpath.join(sysconfig.get_path("scripts"), ENTRY_FILE),)


def service_command(python: str) -> str:
    """The service's command line: the interpreter by full path, isolated mode, this module."""
    return f'"{python}" -I -m keysteward.service_windows'


def check_code_paths(
    win: Win32,
    executable: str,
    search_path: Sequence[str],
    package_dir: str,
    config_dir: str,
    exists: Callable[[str], bool] = os.path.exists,
) -> None:
    """Refuses when anything the service runs can be changed by a non-trusted principal.

    A user-writable file in the service's code path is code execution as the
    service. A search-path entry that does not exist is checked at its nearest
    existing ancestor, because anyone who can write there can create it.
    """
    targets: List[Tuple[str, str]] = [
        ("the interpreter", executable),
        ("the package folder", package_dir),
        ("the config folder", config_dir),
    ]
    targets += [("a search-path entry", entry) for entry in search_path if entry]
    for what, path in targets:
        present = path
        while not exists(present):
            parent = ntpath.dirname(present)
            if parent == present:
                break
            present = parent
        check_trusted_path_windows(present, win, what)


def secure_folders(win: Win32, user_sid: str) -> None:
    """The config folder is changeable only by trusted principals; the state folder
    by the service, and read by the one user."""
    config_dir = ntpath.dirname(cfg.config_path(None))
    state = cfg.state_dir()
    me = service_sid()
    win.secure_folder(config_dir, [SID_SYSTEM, SID_ADMINISTRATORS], [user_sid, me])
    win.secure_folder(state, [me, SID_SYSTEM, SID_ADMINISTRATORS], [user_sid])


class AuditFile(RotatingLog):
    """The audit log: appended per line and rotated by size, never holding a value."""

    def __init__(self, path: str) -> None:
        # Text mode on Windows ended each line with CR LF; rotation keeps that.
        super().__init__(path, terminator=os.linesep.encode("ascii"), encoding="ascii")


def make_loader(
    win: Win32,
    config: cfg.Config,
    table: KeyTable,
    environ: Mapping[str, str],
    audit: Callable[[str], None],
) -> Callable[[], None]:
    """Reads the keys once, after the approval; a stand-in rehearsal reads nothing real."""

    def load() -> None:
        stand_in = stand_in_value(environ)
        # Set but empty is a mistake, not "unset": it must fail, never read the backend.
        if stand_in is not None:
            load_stand_in(table, config.services, stand_in)
            audit(
                "keysteward: serving STAND-IN values; nothing was read from 1Password"
            )
            return
        read_keys(config, table, make_op_checker("", "win32", win))

    return load


def build(
    win: Win32,
    config: cfg.Config,
    *,
    environ: Mapping[str, str],
    audit: Callable[[str], None],
    measured: Optional[frozenset[str]] = None,
    entries: Optional[Tuple[str, ...]] = None,
    elapsed: Optional[Callable[[], float]] = None,
    connector: Connector = https_connector,
    resolver: Resolver = system_resolver,
) -> Tuple[WindowsServer, KeyTable]:
    """The table, the peer verifier, the proxy and the pipe server, not yet bound."""
    served = cfg.MEASURED_PLATFORMS if measured is None else measured
    verifier: "WindowsPeerVerifier | RefuseAll"
    if "win32" in served:
        assert config.user_sid is not None
        verifier = WindowsPeerVerifier(
            win,
            config.user_sid,
            config.sanctioned,
            entry_paths() if entries is None else entries,
            config.agent_env_markers,
        )
    else:
        verifier = RefuseAll(NOT_MEASURED)
        audit(f"keysteward: serving nobody: {NOT_MEASURED}")
    table = KeyTable()
    sink = AuditSink(audit)
    clock = elapsed or make_elapsed(time.time, time.monotonic)
    handler = ProxyHandler(
        config, table, connector=connector, resolver=resolver, log=sink, stamp=_stamp
    )
    assert config.user_sid is not None
    server = WindowsServer(
        win,
        table,
        verifier,
        handler,
        make_loader(win, config, table, environ, audit),
        pipe=cfg.socket_path(config),
        user_sid=config.user_sid,
        services=config.services,
        stamp=_stamp,
        elapsed=clock,
        max_seconds=config.max_seconds,
        limits=config.limits,
        scopes=config.scopes,
        audit=sink,
    )
    return server, table


def _stamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def run(
    win: Win32,
    stop_requested: Callable[[], bool],
    *,
    environ: Optional[Mapping[str, str]] = None,
    search_path: Optional[Sequence[str]] = None,
    executable: Optional[str] = None,
    exists: Callable[[str], bool] = os.path.exists,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Serves until the service control manager asks it to stop. 0 clean, 2 refused to start."""
    env = os.environ if environ is None else environ
    audit = AuditFile(cfg.audit_path())
    try:
        config = cfg.load_config(cfg.config_path(None), win)
        cfg.refuse_key_in_environment(dict(env), config.services)
        if not win.has_privilege(IMPERSONATION_PRIVILEGE):
            raise BrokerError(
                f"the service token does not hold {IMPERSONATION_PRIVILEGE}, "
                "which the peer check needs"
            )
        import keysteward

        check_code_paths(
            win,
            sys.executable if executable is None else executable,
            sys.path if search_path is None else search_path,
            ntpath.dirname(keysteward.__file__),
            ntpath.dirname(cfg.config_path(None)),
            exists,
        )
        harden_windows(win, service_sid())
        server, table = build(win, config, environ=env, audit=audit)
        server.bind()
    except BrokerError as exc:
        audit(f"keysteward: {exc}")
        audit.close()
        return 2
    heartbeat = beat_writer(cfg.status_path(), time.time, table.names, server.cap_at)
    audit(f"keysteward: listening on {cfg.socket_path(config)}")
    try:
        while not stop_requested():
            heartbeat()
            sleep(1.0)
    finally:
        server.stop()
        audit("keysteward: stopped")
        audit.close()
    return 0


def serve() -> int:
    """The entry the service control manager runs."""
    win = real_win32()
    return win.run_service(WINDOWS_SERVICE, lambda stop: run(win, stop))


# ------------------------------- the operator's acts ------------------------


def install(
    win: Win32,
    *,
    python: Optional[str] = None,
    exists: Callable[[str], bool] = os.path.exists,
    sleep: Callable[[float], None] = time.sleep,
) -> List[str]:
    """Checks, then creates and starts the service; run elevated. Returns what it did."""
    # Before anything is read, created or started: a service that would serve
    # nobody must not be installed as if it worked.
    if "win32" not in cfg.MEASURED_PLATFORMS:
        raise BrokerError(f"service install refused: {NOT_MEASURED}")
    if win.service_exists(WINDOWS_SERVICE):
        raise BrokerError("the service is already installed; uninstall it first")
    interpreter = python or sys.executable
    config_file = cfg.config_path(None)
    config_dir = ntpath.dirname(config_file)
    # Close the folders first, so a config a user wrote is judged as it would be read.
    user_sid = _config_user_sid(config_file)
    secure_folders(win, user_sid)
    config = cfg.load_config(config_file, win)
    import keysteward

    check_code_paths(
        win,
        interpreter,
        sys.path,
        ntpath.dirname(keysteward.__file__),
        config_dir,
        exists,
    )
    win.install_service(WINDOWS_SERVICE, service_command(interpreter), ACCOUNT)
    win.start_service(WINDOWS_SERVICE)
    for _ in range(INSTALL_WAIT_SECONDS):
        state = win.service_state(WINDOWS_SERVICE)
        if state == "running":
            return [
                f"installed {WINDOWS_SERVICE} as {ACCOUNT}",
                f"allowed user: {config.user_sid}",
                f"config: {config_file}",
            ]
        if state == "stopped":
            break
        sleep(1.0)
    win.remove_service(WINDOWS_SERVICE)
    raise BrokerError(
        "the service did not stay running, so it was removed; read the audit log in "
        f"{cfg.state_dir()} for the reason"
    )


def _config_user_sid(config_file: str) -> str:
    """The SID the config names, read before the folders are secured (a plain read)."""
    try:
        raw = cfg.read_config_file(config_file)
    except FileNotFoundError:
        raise BrokerError(f"no config file at {config_file}") from None
    sid = raw.get("user_sid")
    if not cfg.is_sid(sid) or not isinstance(sid, str):
        raise BrokerError("user_sid must be an account SID such as S-1-5-21-...")
    return sid


def uninstall(win: Win32) -> List[str]:
    """Removes the service and its folder. Leaves no service, folder or pipe."""
    notes: List[str] = []
    if win.service_exists(WINDOWS_SERVICE):
        win.remove_service(WINDOWS_SERVICE)
        notes.append(f"removed the service {WINDOWS_SERVICE}")
    # Only the folder this install made, and never through a link.
    folder = cfg.install_dir()
    if os.path.isdir(folder) and os.path.realpath(folder) == os.path.abspath(folder):
        shutil.rmtree(folder)
        notes.append(f"removed {folder}")
    return notes or ["nothing to remove"]


def pin_read(win: Win32, path: str) -> List[str]:
    """The signer facts of a file, for the two-source pin act."""
    facts = win.signer_facts(path)
    lines = [
        f"signature valid: {'yes' if facts.trusted else 'no'}",
        f"subject: {facts.subject}",
    ]
    if facts.identity_ekus:
        for oid in sorted(facts.identity_ekus):
            lines.append(f"identity key usage: {oid}")
    else:
        lines.append("identity key usage: none")
    lines.append(f"root public key sha256: {facts.root_key_sha256}")
    lines.append(f"signer public key sha256: {facts.key_sha256}")
    return lines


if __name__ == "__main__":
    sys.exit(serve())
