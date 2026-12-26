"""keysteward daemon: serves named secrets to sanctioned tools over a private socket.

Started by `keysteward start`. It reads the configured items from the password
manager with one `op inject` call (one approval prompt), holds them in process
memory only, and answers one-line JSON requests over a Unix socket (Linux) or a
Mach service (macOS) until the hour cap. Exit status: 0 clean stop, 2 refused to
start or could not read the keys.
"""

from __future__ import annotations

import argparse
import math
import os
import re
import signal
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from keysteward import config as cfg
from keysteward.audit import beat_writer, make_elapsed, utc_stamp
from keysteward.backends.onepassword import read_keys
from keysteward.backends.standin import load_stand_in, stand_in_value
from keysteward.errors import BrokerError
from keysteward.grants import Grants
from keysteward.harden import harden, refuse_weak_ptrace_scope
from keysteward.peer import make_inspector, start_notes
from keysteward.peer.base import PeerVerifier
from keysteward.peer.none import NoInspector
from keysteward.platlog import PlatformLog, category_of, make_sink
from keysteward.proxy import ProxyHandler
from keysteward.ratelimit import (
    HourLimiter,
    RateLimiter,
    hand_out_limiter,
    read_limiter,
)
from keysteward.rotating_log import RotatingLog, follow_stdio
from keysteward.runners import make_op_checker
from keysteward.server import Server, run_until_done
from keysteward.server_mach import MachServer
from keysteward.table import KeyTable

KEYSTEWARD_READY_FD = "KEYSTEWARD_READY_FD"

# Exit status when the server gave up while the daemon was serving.
SERVER_FAILED_EXIT = 3


def server_class(platform: str) -> "type[Server]":
    """The server kind the platform answers requests through."""
    return MachServer if platform == "darwin" else Server


def _stamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _proxy_factory(
    config: cfg.Config, table: KeyTable
) -> "Callable[[Callable[[str], None]], ProxyHandler]":
    """Build the one request handler, with the server's own audit writer."""

    def factory(log: Callable[[str], None]) -> ProxyHandler:
        return ProxyHandler(config, table, log=log, stamp=_stamp)

    return factory


def _send_ready_on_fd() -> None:
    """Tell start the daemon runs its own code, so any interpreter re-exec is over.

    Writes one byte to the pipe named by the variable and removes the variable,
    so nothing the daemon starts inherits it.
    """
    raw = os.environ.pop(KEYSTEWARD_READY_FD, "")
    if not raw.isdecimal():
        return
    fd = int(raw)
    try:
        os.write(fd, b".")
        os.close(fd)
    except OSError:
        pass


_sink: Optional[RotatingLog] = None


_AUDIT_LINE = re.compile(r"(audit|grant) \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ")
# The platform log, set once the daemon is serving; None before and in tests.
_platform: Optional[PlatformLog] = None


def _log(line: str) -> None:
    # An audit or grant line already carries its own time, and readers match its
    # start, so it is written as it is. Every other line gets the time after the
    # prefix.
    if not _AUDIT_LINE.match(line):
        line = f"{utc_stamp()} {line}"
    if _sink is not None:
        _sink(f"keysteward: {line}")
    else:
        print(f"keysteward: {line}", file=sys.stderr, flush=True)
    # The file is written first; the platform log is a best-effort second copy.
    category = category_of(line)
    if _platform is not None and category is not None:
        _platform.emit(category, line)


def _own_log() -> Optional[RotatingLog]:
    """The rotating writer for the file `start` gave this process as stderr.

    Only when stderr is that very file: a daemon run by hand, with stderr on a
    terminal or a pipe, keeps writing there and nothing is rotated.
    """
    path = cfg.log_path()
    try:
        if not os.path.samestat(os.fstat(2), os.stat(path)):
            return None
    except OSError:
        return None
    return RotatingLog(path, on_reopen=follow_stdio)


def _close_platform() -> None:
    """Ends the platform log's writer; safe when none was made."""
    global _platform
    if _platform is not None:
        _platform.close()
        _platform = None


def _wait_for_stop(
    stop: threading.Event,
    server: Server,
    seconds: float,
    tick: Optional[Callable[[], None]] = None,
) -> bool:
    """Wait up to `seconds`; True as soon as a stop was asked for or the server gave up.

    Polled in short slices so a server that failed ends the daemon at once, not at
    the next heartbeat. `tick` runs once a slice: it is how a cut the operator just
    wrote is seen within a second even when no request arrives.
    """
    deadline = time.monotonic() + seconds
    while True:
        if tick is not None:
            tick()
        if stop.is_set() or server.failed.is_set():
            return True
        left = deadline - time.monotonic()
        if left <= 0:
            return False
        stop.wait(min(left, 0.25))


def status_budget(
    config: cfg.Config,
    limiter: RateLimiter,
    hand_out: HourLimiter,
    grants: Optional[Grants] = None,
    platform: Optional[PlatformLog] = None,
) -> Dict[str, Any]:
    """Counts and service names only, for `status`; never a value."""
    hour_used, minute_used = limiter.usage()
    data: Dict[str, Any] = {
        "limits": {"hour": limiter.total, "service_minute": limiter.per_service},
        "hour_used": hour_used,
        "minute_used": minute_used,
        "modes": {
            "hand_out": list(config.get_services),
            "proxy": [name for name in config.services if name in config.proxies],
        },
        "hand_out": {
            "limit": hand_out.limit,
            "source": config.hand_out_source,
            "used": hand_out.usage(),
        },
    }
    if grants is not None:
        data["sessions"] = grants.snapshot()
    if platform is not None:
        data["platform_log"] = platform.status_word
    if config.proxies:
        data["proxy_rate"] = {
            "hour": config.limits.per_hour,
            "service_minute": config.limits.per_service_per_minute,
        }
        data["proxy_connections"] = {
            "limit": config.limits.connections,
            "source": config.proxy_connections_source,
            "per_program": {
                "limit": config.limits.per_tool_connections,
                "source": config.proxy_per_program_source,
            },
        }
        data["proxy_idle"] = {
            "limit": math.ceil(config.limits.idle_seconds),
            "source": config.proxy_idle_source,
        }
    return data


def main(argv: List[str]) -> int:
    global _sink, _platform
    _send_ready_on_fd()
    _sink = _own_log()
    parser = argparse.ArgumentParser(prog="keysteward-daemon", description=__doc__)
    parser.add_argument("--config", help="config file; see the environment default")
    args = parser.parse_args(argv)
    elapsed = make_elapsed(time.time, lambda: time.clock_gettime(time.CLOCK_MONOTONIC))
    table = KeyTable()
    server: Optional[Server] = None
    grants: Optional[Grants] = None
    # The status writer exists after the server binds; a grant event before then
    # has nothing to rewrite.
    write_status: List[Callable[[], None]] = [lambda: None]
    beat_file = cfg.status_path()
    try:
        cfg.refuse_in_agent_session(dict(os.environ))
        config = cfg.load_config(cfg.config_path(args.config))
        cfg.refuse_in_agent_session(dict(os.environ), config.agent_env_markers)
        if stand_in_value(os.environ) is None:
            from keysteward import session

            session.verify_daemon(getattr(config, "agent_programs", ()))
        cfg.refuse_key_in_environment(dict(os.environ), config.services)
        # An unmeasured host must not hold keys at all, so the rule is checked
        # before any read.
        if cfg.PLATFORM.startswith("linux") and "linux" not in cfg.MEASURED_PLATFORMS:
            raise BrokerError(
                "Linux is not served until the peer check has been measured on a real"
                " Linux machine; nothing was read from the password manager"
            )
        harden()
        inspector = make_inspector()
        if isinstance(inspector, NoInspector) and inspector.refusal_why is not None:
            # This kernel cannot hold a peer identity, so start refuses before any read.
            raise BrokerError(inspector.reason)
        for note in start_notes(inspector):
            _log(note)
        # Through the factory only, so a value past its ceiling cannot serve.
        limiter = read_limiter(
            config.max_reads_per_hour, config.max_reads_per_service_per_minute
        )
        hand_out = hand_out_limiter(config.hand_out_max_per_hour)
        _platform = PlatformLog(make_sink())
        grants = Grants(
            info=inspector.info,
            own_uid=os.getuid(),
            log=_log,
            changed=lambda: write_status[0](),
            agent_programs=config.agent_programs,
            extra_markers=config.agent_env_markers,
            session_cap=config.session_max_per_hour,
            none_cap=config.no_session_max_per_hour,
            programs=tuple(config.sanctioned),
            program_caps=config.program_budgets,
            cuts_path=cfg.cuts_path(),
        )
        server = server_class(cfg.PLATFORM)(
            table,
            PeerVerifier(
                inspector,
                config.sanctioned,
                os.getuid(),
                interpreters=config.interpreters,
            ),
            cfg.socket_path(config),
            services=config.services,
            scopes=config.scopes,
            get_services=config.get_services,
            log=_log,
            elapsed=elapsed,
            max_seconds=config.max_seconds,
            limiter=limiter,
            hand_out=hand_out,
            proxy_factory=(_proxy_factory(config, table) if config.proxies else None),
            grants=grants,
        )
        # The lock first, so a second start never asks for a second fingerprint.
        server.acquire()
        # Before the socket opens: a cut whose process still lives is carried,
        # and a file that cannot be read cuts every session instead of stopping
        # the service.
        carried = grants.carry()
        stand_in = stand_in_value(os.environ)
        # Set but empty is a mistake, not "unset": it must fail, never read the backend.
        if stand_in is not None:
            load_stand_in(table, config.services, stand_in)
            _log("serving STAND-IN values; nothing was read from 1Password")
        else:
            # The `op` child is what Yama protects, so a stand-in broker, which
            # runs no `op`, needs no level. The check precedes any read.
            if cfg.PLATFORM.startswith("linux"):
                refuse_weak_ptrace_scope()
            read_keys(config, table, make_op_checker(config.op))
        server.bind()
    except BrokerError as exc:
        _log(str(exc))
        table.wipe()
        if server is not None:
            server.stop()
        _close_platform()
        return 2
    except OSError as exc:
        # An error built from a message alone has no strerror; its text is the
        # service name and the codes this code wrote, never a value.
        _log(f"could not start: {exc.strerror or str(exc) or type(exc).__name__}")
        table.wipe()
        if server is not None:
            server.stop()
        _close_platform()
        return 2
    stop = threading.Event()
    for name in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(name, lambda *_: stop.set())

    assert grants is not None and _platform is not None
    platform = _platform
    write_status[0] = beat_writer(
        beat_file,
        time.time,
        table.names,
        lambda: time.time() + config.max_seconds - elapsed(),
        budget=lambda: status_budget(config, limiter, hand_out, grants, platform),
    )
    status_now = write_status[0]

    def heartbeat() -> None:
        # The sweep drops the row of a root that is gone and reads the cut file;
        # the drop report reaches the file log even if the platform call stalls.
        assert grants is not None
        grants.sweep()
        platform.report(_log)
        status_now()

    _log(
        f"session limits session_per_hour={config.session_max_per_hour or 'none'} "
        f"no_session_per_hour={config.no_session_max_per_hour or 'none'} "
        f"program_pools={len(config.program_budgets)} "
        f"cuts_carried={len(carried)} platform_log={platform.status_word}"
    )
    hour_source, minute_source = config.read_limit_sources
    _log(
        f"limits reads_per_hour={limiter.total} "
        f"reads_per_service_per_minute={limiter.per_service} "
        f"source={hour_source},{minute_source} "
        f"proxy_connections={config.limits.connections}"
    )
    # Lines of their own, so the limits line keeps the fields it always had.
    _log(
        f"hand-out limit hand_out_per_hour={hand_out.limit} "
        f"source={config.hand_out_source}"
    )
    if config.proxies:
        _log(
            f"proxy rate calls_per_hour={config.limits.per_hour} "
            f"calls_per_service_per_minute={config.limits.per_service_per_minute}"
        )
        _log(
            "proxy limits "
            f"per_program={config.limits.per_tool_connections} "
            f"idle_seconds={math.ceil(config.limits.idle_seconds)} "
            f"source={config.proxy_per_program_source},{config.proxy_idle_source}"
        )
    _log(f"serving {', '.join(table.names())}")
    if config.proxies:
        _log(
            "proxy serving "
            + ", ".join(name for name in config.services if name in config.proxies)
        )
    assert server is not None
    try:
        run_until_done(
            server,
            elapsed=elapsed,
            max_seconds=config.max_seconds,
            wait=lambda seconds: _wait_for_stop(
                stop, server, seconds, tick=grants.check_cuts
            ),
            heartbeat=heartbeat,
        )
    finally:
        server.stop()
        try:
            os.unlink(beat_file)
        except OSError:
            pass
        _log("stopped")
        _close_platform()
    return SERVER_FAILED_EXIT if server.failed.is_set() else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
