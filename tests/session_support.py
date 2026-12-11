"""Real-machine helpers for the two-session measurements.

A stand-in daemon, a name holder or a probe runs either in the login session or
in a launchd job of the Background session, with private state and a stand-in
value. Every job label starts with `com.ildan.kstest.`, its property list lives
in the caller's temporary folder, and the job is booted out when the handle is
closed.
"""

from __future__ import annotations

import os
import plistlib
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from keysteward import cli
from keysteward.peer import base as pbase
from mach_support import PRELUDE
from old_names import OLD_VARIABLE_PREFIX
from test_broker import FIVE, SENTINEL, write_config

LABEL_PREFIX = "com.ildan.kstest."
DOMAIN = f"user/{os.getuid()}"
WAIT_SECONDS = 40.0

# Each program below follows PRELUDE, which defines `kernel` and `mach` and imports sys.
PROBE = """
import json, secrets, subprocess
first = "com.ildan.kstest.probe." + secrets.token_hex(5)
second = "com.ildan.kstest.probe." + secrets.token_hex(5)
check_in_kr, _port = kernel.check_in(first)
registered = kernel.new_port(16, send_right=True)
register_kr = kernel.register(second, registered)
look_up_kr = [kernel.look_up(first)[0], kernel.look_up(second)[0]]
manager = subprocess.run(
    ["launchctl", "managername"], capture_output=True, text=True
).stdout.strip()
print(json.dumps({"session": manager, "check_in_kr": check_in_kr,
    "register_kr": register_kr, "look_up_kr": look_up_kr}))
"""

LOOK = """
import json, subprocess
kr, send = kernel.look_up(sys.argv[1])
answered = False
if kr == 0:
    reply = kernel.new_port(5)
    out = mach.Outgoing(dest=send, dest_right=mach.COPY_SEND, msg_id=mach.MSG_HELLO,
        body=b'{"v": 3, "op": "hello"}\\n', reply=reply, reply_right=mach.MAKE_SEND_ONCE)
    if kernel.send(out, 2000) == 0:
        answered = isinstance(kernel.receive(reply, 5000), mach.Received)
manager = subprocess.run(
    ["launchctl", "managername"], capture_output=True, text=True
).stdout.strip()
print(json.dumps({"session": manager, "look_up_kr": kr, "answered": answered}))
"""

HOLD = """
import json, os, time
name, stop, record = sys.argv[1:4]
kr, port = kernel.check_in(name)
port = port if not kr else kernel.new_port(16, send_right=True)
if kr and kernel.register(name, port):
    sys.exit(3)
print("up", os.getpid(), flush=True)
body = (json.dumps({"ok": True, "v": 3}) + chr(10)).encode()
deadline = time.monotonic() + 120
with open(record, "a") as log:
    while time.monotonic() < deadline and not os.path.exists(stop):
        got = kernel.receive(port, 200)
        if not isinstance(got, mach.Received):
            continue
        log.write(str(got.msg_id) + chr(10))
        log.flush()
        right = got.take_reply()
        got.destroy()
        if right:
            out = mach.Outgoing(dest=right, dest_right=mach.MOVE_SEND_ONCE,
                msg_id=mach.MSG_ANSWER, body=body)
            kernel.send(out, 2000)
"""


def launchctl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["launchctl", *args], capture_output=True, text=True, timeout=60
    )


def session_name() -> str:
    """The launchd session this process answers to."""
    return launchctl("managername").stdout.strip()


def left_over_labels() -> List[str]:
    """Every line of this user's domains that names a test job."""
    found: List[str] = []
    for domain in (f"gui/{os.getuid()}", DOMAIN):
        for line in launchctl("print", domain).stdout.splitlines():
            if LABEL_PREFIX in line:
                found.append(line.strip())
    return found


def python_argv(code: str, *args: str) -> List[str]:
    """A clean interpreter running `code` after PRELUDE, with `args` after it."""
    return [sys.executable, "-I", "-c", PRELUDE + code, *args]


class Script:
    """One program run in the login session ("aqua") or in a Background job."""

    def __init__(
        self,
        mode: str,
        folder: Path,
        name: str,
        argv: Sequence[str],
        env: Optional[Dict[str, str]] = None,
    ) -> None:
        self.mode = mode
        self.out = folder / f"{name}.{uuid.uuid4().hex[:6]}.out"
        self.out.touch()
        self.label = ""
        self.proc: Optional["subprocess.Popen[bytes]"] = None
        environment = env or {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        if mode == "aqua":
            with open(self.out, "ab") as log:
                self.proc = subprocess.Popen(
                    list(argv),
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=log,
                    close_fds=True,
                    start_new_session=True,
                    env=environment,
                )
            return
        self.label = f"{LABEL_PREFIX}{name}.{uuid.uuid4().hex[:8]}"
        plist = folder / f"{self.label}.plist"
        with open(plist, "wb") as handle:
            plistlib.dump(
                {
                    "Label": self.label,
                    "ProgramArguments": list(argv),
                    "EnvironmentVariables": environment,
                    "RunAtLoad": True,
                    "KeepAlive": False,
                    "StandardOutPath": str(self.out),
                    "StandardErrorPath": str(self.out),
                    "LimitLoadToSessionType": "Background",
                    "WorkingDirectory": str(folder),
                },
                handle,
            )
        done = launchctl("bootstrap", DOMAIN, str(plist))
        if done.returncode != 0:
            raise RuntimeError(f"bootstrap failed: {done.stderr.strip()}")

    def _print(self) -> str:
        return launchctl("print", f"{DOMAIN}/{self.label}").stdout

    def running(self) -> bool:
        if self.proc is not None:
            return self.proc.poll() is None
        return "(never exited)" in self._print()

    def pid(self) -> int:
        if self.proc is not None:
            return self.proc.pid
        for line in self._print().splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[0] == "pid" and parts[1] == "=":
                return int(parts[2])
        return 0

    def exit_code(self) -> Optional[int]:
        """The program's exit status once it has ended, else None."""
        if self.proc is not None:
            return self.proc.returncode
        for line in self._print().splitlines():
            if "last exit code =" in line:
                tail = line.split("=", 1)[1].strip()
                return int(tail) if tail.lstrip("-").isdigit() else None
        return None

    def wait(self, seconds: float = WAIT_SECONDS) -> bool:
        """True once the program has ended."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if not self.running():
                return True
            time.sleep(0.2)
        return not self.running()

    def output(self) -> str:
        return self.out.read_text(errors="replace")

    def wait_for(self, text: str, seconds: float = WAIT_SECONDS) -> bool:
        """True once the program's output holds `text`."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if text in self.output():
                return True
            time.sleep(0.2)
        return text in self.output()

    def close(self) -> None:
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
            return
        launchctl("bootout", f"{DOMAIN}/{self.label}")
        deadline = time.monotonic() + WAIT_SECONDS
        while time.monotonic() < deadline:
            if launchctl("print", f"{DOMAIN}/{self.label}").returncode != 0:
                return
            time.sleep(0.2)


class Instance:
    """The private folder, configuration and environment of one stand-in daemon."""

    def __init__(self, folder: Path, programs: Dict[str, Path]) -> None:
        self.folder = folder
        self.path = str(folder / "inst" / "b.sock")
        state = folder / "state"
        sanctioned = {
            name: {"path": str(path), "services": list(FIVE)}
            for name, path in programs.items()
        }
        config = write_config(
            folder, sanctioned=sanctioned, interpreters=[sys.executable]
        )
        self.log = folder / "broker.log"
        self.script: Optional[Script] = None
        self.status = state / "keysteward" / "status"
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "XDG_STATE_HOME": str(state),
            "KEYSTEWARD_SOCKET": self.path,
            "KEYSTEWARD_LOG": str(self.log),
            "KEYSTEWARD_STATUS": str(self.status),
            "KEYSTEWARD_CONFIG": str(config),
            "KEYSTEWARD_STAND_IN_VALUE": SENTINEL,
        }

    def daemon(self, mode: str) -> Script:
        argv = [sys.executable, "-I", "-m", cli.DAEMON_MODULE]
        self.script = Script(mode, self.folder, "daemon", argv, self.env)
        return self.script

    def client_env(self) -> Dict[str, str]:
        """A client's environment: this instance and a private state folder."""
        env = {
            name: value
            for name, value in os.environ.items()
            if not name.startswith(OLD_VARIABLE_PREFIX)
            and not pbase.is_injection_env(name)
        }
        env["KEYSTEWARD_SOCKET"] = self.path
        env["XDG_STATE_HOME"] = str(self.folder / "client-state")
        (self.folder / "client-state").mkdir(exist_ok=True)
        return env

    def wait_serving(self, seconds: float = WAIT_SECONDS) -> bool:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if self.status.exists():
                return True
            time.sleep(0.2)
        return self.status.exists()

    def log_text(self) -> str:
        """The daemon's output and its log file, whichever holds lines."""
        text = self.script.output() if self.script is not None else ""
        try:
            return text + self.log.read_text(errors="replace")
        except OSError:
            return text
