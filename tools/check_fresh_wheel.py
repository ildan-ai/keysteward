#!/usr/bin/env python3
"""Run the installed console scripts of a wheel in a fresh environment and check what they say.

    check_fresh_wheel.py --venv DIR

DIR is a virtual environment that holds only the wheel, made on the machine this runs
on, with the source tree removed. Every script must answer `--help`, and the package
must come from DIR's site-packages. The usage refusals are checked on every platform.
On Windows the shipped build does not serve, so the installed tool must also refuse
to hand out a key and refuse to install the service, each with its exit status and
its message. A refusal that does not happen as written fails the run. Exit status 0
when every check holds, 1 on a failed check, 2 on bad usage.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

SCRIPTS = (
    "keysteward",
    "key-broker-get",
    "key-broker-start",
    "key-broker-stop",
    "key-broker-status",
)
TIMEOUT_SECONDS = 60

# (arguments, exit status, text stderr must hold, whether stderr must be exactly it)
Case = Tuple[Sequence[str], int, str, bool]

# What `get` says on Windows. A test holds it equal to the text the package ships.
PROXY_ONLY = (
    "keysteward on Windows does not hand out keys; it sends your request for you, "
    "see keysteward.client.request"
)


def bin_dir(venv: Path, windows: bool) -> Path:
    """A Windows environment keeps its programs in Scripts, with .exe on each."""
    return venv / ("Scripts" if windows else "bin")


def common_cases() -> List[Tuple[str, Case]]:
    return [
        ("keysteward", ((), 2, "usage: keysteward", False)),
        ("key-broker-get", ((), 2, "usage: key-broker-get <SERVICE>", True)),
    ]


def posix_cases() -> List[Tuple[str, Case]]:
    """No service can be installed on macOS or Linux, and the refusal is one line."""
    line = "keysteward: service is available on Windows only"
    return [
        ("keysteward", (("service", "install"), 2, line, True)),
        ("keysteward", (("service", "uninstall"), 2, line, True)),
        ("keysteward", (("--opt", "status"), 2, "usage: keysteward", False)),
    ]


def windows_cases() -> List[Tuple[str, Case]]:
    """The shipped build does not serve on Windows; each of these must say so."""
    return [
        ("key-broker-get", (("ALPHA_API_KEY",), 15, PROXY_ONLY, True)),
        ("keysteward", (("get", "ALPHA_API_KEY"), 15, PROXY_ONLY, True)),
        (
            "keysteward",
            (
                ("service", "install"),
                1,
                "key-broker: service install refused: Windows serves nobody",
                False,
            ),
        ),
        ("keysteward", (("service",), 2, "usage: keysteward", False)),
    ]


def run_one(program: Path, args: Sequence[str]) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(
        [str(program), *args],
        capture_output=True,
        text=True,
        timeout=TIMEOUT_SECONDS,
        stdin=subprocess.DEVNULL,
    )


def check_import_place(venv: Path, windows: bool) -> List[str]:
    """The package must be the installed one, not a checkout that was left on the path."""
    python = bin_dir(venv, windows) / ("python.exe" if windows else "python")
    done = subprocess.run(
        [str(python), "-I", "-c", "import keysteward; print(keysteward.__file__)"],
        capture_output=True,
        text=True,
        timeout=TIMEOUT_SECONDS,
        stdin=subprocess.DEVNULL,
    )
    if done.returncode != 0:
        return [f"the installed package does not import: {done.stderr.strip()[-300:]}"]
    where = done.stdout.strip()
    if "site-packages" not in where:
        return [f"the package was not imported from site-packages: {where}"]
    return []


SERVICE_NOT_INSTALLED = 1060  # sc.exe: the service does not exist


def service_state() -> int:
    """sc.exe's exit status for the keysteward service: 1060 when none is installed."""
    # The system copy by full path, so a program of the same name found earlier on
    # the search path cannot answer for it.
    sc = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "sc.exe")
    done = subprocess.run(
        [sc, "query", "keysteward"],
        capture_output=True,
        text=True,
        timeout=TIMEOUT_SECONDS,
        stdin=subprocess.DEVNULL,
    )
    return done.returncode


def check(venv: Path, windows: bool) -> List[str]:
    """Every failed check, one line each; an empty list means all held."""
    failures = check_import_place(venv, windows)
    suffix = ".exe" if windows else ""
    scripts = bin_dir(venv, windows)
    for name in SCRIPTS:
        program = scripts / f"{name}{suffix}"
        if not program.is_file():
            failures.append(f"{name}: not installed at {program}")
            continue
        done = run_one(program, ["--help"])
        if done.returncode != 0:
            failures.append(f"{name} --help: exit {done.returncode}, wanted 0")
        elif not done.stdout.startswith("usage: ") or done.stderr != "":
            failures.append(
                f"{name} --help: no usage line on stdout, or text on stderr"
            )
    cases = common_cases() + (windows_cases() if windows else posix_cases())
    for name, (args, status, text, exact) in cases:
        program = scripts / f"{name}{suffix}"
        if not program.is_file():
            continue
        done = run_one(program, args)
        label = f"{name} {' '.join(args)}".strip()
        if done.returncode != status:
            failures.append(f"{label}: exit {done.returncode}, wanted {status}")
        elif exact and done.stderr.strip() != text:
            failures.append(f"{label}: stderr is not exactly {text!r}")
        elif text not in done.stderr:
            failures.append(f"{label}: stderr lacks {text!r}")
        elif done.stdout.strip() and status != 0:
            failures.append(f"{label}: a refusal wrote to stdout")
    if windows and service_state() != SERVICE_NOT_INSTALLED:
        # The runner is an administrator, so a refusal that did not hold would have
        # installed the service; the phrase on stderr alone would not show that.
        failures.append("a keysteward service exists after the refused install")
    return failures


def run(argv: List[str], windows: Optional[bool] = None) -> int:
    parser = argparse.ArgumentParser(prog="check_fresh_wheel.py", description=__doc__)
    parser.add_argument("--venv", required=True, type=Path)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    on_windows = (os.name == "nt") if windows is None else windows
    if not args.venv.is_dir():
        print(f"no such environment: {args.venv}", file=sys.stderr)
        return 2
    failures = check(args.venv, on_windows)
    for line in failures:
        print(f"FAIL {line}", file=sys.stderr)
    if failures:
        return 1
    print(f"fresh-environment checks held ({'windows' if on_windows else 'posix'})")
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
