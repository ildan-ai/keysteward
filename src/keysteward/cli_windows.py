"""`start`, `stop`, `status`, `service` and `request` on Windows.

`start` is a request on the pipe, not a process spawn: the service is already
running and idle, and `load` asks it to read the keys once, after one approval on
the user's desktop. `stop` wipes them. The service is installed and removed by the
operator, elevated, with `service install` and `service uninstall`.
"""

from __future__ import annotations

import sys
from typing import List, Optional, Sequence

from keysteward import cli, service_windows
from keysteward import config as cfg
from keysteward.client_windows import LOAD_HINT, RequestError, control, request
from keysteward.errors import BrokerError
from keysteward.winapi import Win32, real_win32

# What every verb that talks to the service says in this release.
CLIENT_REFUSED = (
    "keysteward on Windows does not talk to the service in this release; "
    "no service serves the pipe yet"
)

USAGE = (
    "usage: keysteward {start|stop|status|get <SERVICE>|"
    "request <SERVICE> <METHOD> <PATH> [--header NAME:VALUE ...] [--body-file FILE]|"
    "service {install|uninstall|pin-read <FILE>}}"
)
HELP = (
    cli.HELP + "\n"
    "  request send one request through the service (refused in this release)\n"
    "  service install, uninstall or read the signer of a file (elevated, the operator's act)"
)


def run(verb: str, rest: List[str], win: Optional[Win32] = None) -> Optional[int]:
    """The exit status for a Windows verb, or None when the verb is not Windows's.

    Every verb that talks to the service refuses in this release, before any pipe
    is opened: nothing legitimate serves the pipe. The handlers below are kept whole
    for the release that re-enables them.
    """
    if (verb in ("start", "stop", "status") and not rest) or verb == "request":
        cli._say(CLIENT_REFUSED, err=True)
        return 1
    if verb == "service":
        return _service(rest, win)
    return None


def _start(win: Optional[Win32]) -> int:
    if cli._in_agent_session():
        cli._say(cli.START_REFUSAL, err=True)
        return 1
    machine = win or real_win32()
    try:
        loaded = cfg.load_config(cfg.config_path(None), machine)
    except BrokerError as exc:
        cli._say(f"key-broker: {exc}", err=True)
        return 1
    if cli._in_agent_session(loaded.agent_env_markers):
        cli._say(cli.START_REFUSAL, err=True)
        return 1
    # The operator reads what will be trusted before any approval is asked for.
    cli._say("sanctioned tools this start will serve:")
    for name, path in sorted(loaded.sanctioned.items()):
        cli._say(f"  {name}: {path}")
        cli._say(f"    services: {', '.join(loaded.scopes[name])}")
    cli._say("approve the 1Password prompt on your desktop")
    try:
        answer = control("load", machine)
    except RequestError as exc:
        cli._say(str(exc), err=True)
        return 1
    cli._say(f"key broker is {answer.get('state')}; you can close this terminal")
    return 0


def _stop(win: Optional[Win32]) -> int:
    if cli._in_agent_session():
        cli._say(
            "refusing: stopping the key broker cuts key access for every tool; "
            "the operator runs it",
            err=True,
        )
        return 1
    try:
        control("stop", win or real_win32())
    except RequestError as exc:
        cli._say(str(exc), err=True)
        return 1
    cli._say("stopped: the held keys are wiped")
    return 0


def _status(win: Optional[Win32]) -> int:
    """Exit 0 serving, 1 idle or past the cap, 2 the service is not running."""
    code = _service_state(win)
    cli.say_log_state(cfg.audit_path())
    return code


def _service_state(win: Optional[Win32]) -> int:
    try:
        answer = control("status", win or real_win32())
    except RequestError as exc:
        cli._say(str(exc), err=True)
        return 2
    state = answer.get("state")
    if state != "loaded":
        cli._say(f"stale: the service is {state}")
        cli._say(LOAD_HINT)
        return 1
    services = answer.get("services")
    names = ", ".join(str(n) for n in services) if isinstance(services, list) else ""
    cli._say(f"fresh: {answer.get('seconds_left')}s to the cap, serving {names}")
    return 0


def _request(args: Sequence[str], win: Optional[Win32]) -> int:
    """`request SERVICE METHOD PATH`: the body of the answer to stdout, the status to stderr."""
    parsed = _parse_request(args)
    if parsed is None:
        cli._say(USAGE, err=True)
        return 2
    service, method, path, headers, body = parsed
    try:
        answer = request(service, method, path, headers, body, win=win)
        cli._say(f"status {answer.status}", err=True)
        for chunk in answer.chunks:
            sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
    except RequestError as exc:
        cli._say(str(exc), err=True)
        return 1
    return 0


def _parse_request(
    args: Sequence[str],
) -> "Optional[tuple[str, str, str, dict[str, str], bytes]]":
    positional: List[str] = []
    headers: dict[str, str] = {}
    body = b""
    items = list(args)
    while items:
        item = items.pop(0)
        if item == "--header" and items:
            name, separator, value = items.pop(0).partition(":")
            if not separator or not name:
                return None
            headers[name.strip()] = value.strip()
        elif item == "--body-file" and items:
            try:
                with open(items.pop(0), "rb") as fh:
                    body = fh.read()
            except OSError:
                return None
        else:
            positional.append(item)
    if len(positional) != 3:
        return None
    return positional[0], positional[1], positional[2], headers, body


def _service(args: Sequence[str], win: Optional[Win32]) -> int:
    if not args:
        cli._say(USAGE, err=True)
        return 2
    machine = win or real_win32()
    try:
        if args == ["install"]:
            notes = service_windows.install(machine)
        elif args == ["uninstall"]:
            notes = service_windows.uninstall(machine)
        elif len(args) == 2 and args[0] == "pin-read":
            notes = service_windows.pin_read(machine, args[1])
        else:
            cli._say(USAGE, err=True)
            return 2
    except (BrokerError, OSError) as exc:
        cli._say(f"key-broker: {exc}", err=True)
        return 1
    for note in notes:
        cli._say(note)
    return 0
