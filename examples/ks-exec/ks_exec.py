#!/usr/bin/env -S python3 -I
"""Fetch secrets with the keysteward client and hand them to a command's env.

Usage:

    ks_exec.py [--client PATH] --env ENVVAR=SERVICE [--env ENVVAR=SERVICE ...]
               -- COMMAND [ARG ...]

For each ``--env`` the wrapper runs ``CLIENT get SERVICE`` and places the
value in the environment variable ENVVAR of COMMAND, which then replaces the
wrapper via execvpe.  The value exists only in that child environment: it is
never placed on argv, printed, logged or written to a file.  It is not a
general-purpose secret manager and it never echoes what it fetches.

Any usage error, client failure or unusable value fails closed: the command
is never started.
"""

import os
import re
import resource
import subprocess
import sys

USAGE = "usage: ks_exec.py [--client PATH] --env ENVVAR=SERVICE -- COMMAND [ARG ...]\n"

VAR_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
SERVICE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")

MAX_VALUE = 65536


def fail(code: int, message: str) -> int:
    # Fixed lines only, so a value can never end up in a message.
    sys.stderr.write(message)
    return code


def fetch(client: str, service: str) -> bytes:
    # Exact argv, stdin from /dev/null, stderr inherited, stdout piped.
    try:
        proc = subprocess.run(
            [client, "get", service],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            check=False,
        )
    except OSError:  # the client cannot be run at all (e.g. missing file)
        raise SystemExit(fail(127, "ks-exec: cannot run client\n"))
    if proc.returncode < 0:  # killed by a signal: no meaningful exit code
        fail(1, "ks-exec: client failed\n")
        raise SystemExit(1)
    if proc.returncode != 0:
        raise SystemExit(proc.returncode)
    value = proc.stdout
    if not value or len(value) > MAX_VALUE:
        raise SystemExit(fail(1, "ks-exec: unusable value\n"))
    try:
        value.decode("utf-8")
    except UnicodeDecodeError:
        raise SystemExit(fail(1, "ks-exec: unusable value\n"))
    if b"\x00" in value:
        raise SystemExit(fail(1, "ks-exec: unusable value\n"))
    return value


def main(argv: list[str]) -> int:
    # The value will sit in a process environment; a core file would write it
    # to disk, so none is allowed (the command inherits the limit).
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    client = "keysteward"
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--":
            i += 1
            break
        if arg == "--client":
            if i + 1 >= len(argv):
                return fail(2, USAGE)
            client = argv[i + 1]
            i += 2
        elif arg == "--env":
            if i + 1 >= len(argv):
                return fail(2, USAGE)
            i += 1
            pair = argv[i]
            name, sep, service = pair.partition("=")
            if (
                not sep
                or not VAR_RE.fullmatch(name)
                or not SERVICE_RE.fullmatch(service)
            ):
                return fail(2, USAGE)
            if name in seen:  # a repeated variable is ambiguous, refuse it
                return fail(2, USAGE)
            seen.add(name)
            pairs.append((name, service))
            i += 1
        else:
            return fail(2, USAGE)
    command = argv[i:]
    if not pairs or not command:
        return fail(2, USAGE)

    env = os.environ.copy()
    for name, service in pairs:
        env[name] = fetch(client, service).decode("utf-8")

    try:
        os.execvpe(command[0], command, env)
    except OSError:
        return fail(127, f"ks-exec: cannot run {command[0]}\n")
    return 0  # pragma: no cover - execvpe does not return


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
