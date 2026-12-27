"""The real launcher on the real Linux kernel.

These build `native/ks-launch.c` (or use the packaged launcher named by
KS_PACKAGED_LAUNCHER) and run real processes. A case whose precondition is missing
(Yama at 2, unprivileged namespaces, strace, sudo for the positive controls) skips on
a developer machine and fails when KS_LINUX_FULL=1, which the Linux CI job sets, so a
skipped control is never mistaken for a passed one.
"""

import dataclasses
import fcntl
import getpass
import json
import os
import pty
import re
import shutil
import signal
import subprocess
import sys
import termios
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from keysteward.peer import base as pbase
from keysteward.peer import launch as plaunch
from keysteward.peer import linux as plinux
from keysteward.trust import check_trusted_path
from launcher_support import Conn
from test_broker import FIVE, Rig, needs_peerpidfd, run_as

REPO = Path(__file__).resolve().parent.parent
SOURCE = REPO / "native" / "ks-launch.c"
FULL = os.environ.get("KS_LINUX_FULL") == "1"
pytestmark = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="reads the Linux kernel"
)


def clean_env() -> Dict[str, str]:
    """This process's environment without a name the launcher refuses.

    A runner can export a loader variable (a shared Python needs one); the launcher
    stops on it, as it should, so a child that must run starts without it.
    """
    return {k: v for k, v in os.environ.items() if not plaunch.launcher_refuses(k)}


def ancestors_have_a_refused_name() -> bool:
    """Whether this test process itself started with a name the walk refuses."""
    raw = Path("/proc/self/environ").read_bytes().split(b"\0")
    return any(
        plaunch.launcher_refuses(entry.split(b"=", 1)[0].decode(errors="replace"))
        for entry in raw
        if b"=" in entry
    )


def need(condition: bool, why: str) -> None:
    """A missing precondition skips here and fails in the full Linux run."""
    if not condition:
        if FULL:
            pytest.fail(f"precondition missing in the full run: {why}")
        pytest.skip(why)


def interpreter_choice() -> str:
    """A Python the trusted-path walk accepts: the running one, else the system's."""
    for candidate in (sys.executable, "/usr/bin/python3"):
        try:
            check_trusted_path(candidate, os.getuid(), "interpreter")
        except Exception:
            continue
        return candidate
    pytest.skip("no interpreter passes the trusted-path walk on this machine")
    raise AssertionError("unreachable")


def base_interpreter() -> str:
    """A trusted Python whose real path holds no venv config, in any venv layout.

    A venv built with copies has its own real path inside the venv, which the
    argv-reading rules refuse by design; the forger must name a file they accept.
    """
    seen = []
    for candidate in (
        getattr(sys, "_base_executable", sys.executable),
        "/usr/bin/python3",
        sys.executable,
    ):
        real = os.path.realpath(candidate)
        if real in seen:
            continue
        seen.append(real)
        if pbase.holds_venv_config(real):
            continue
        try:
            check_trusted_path(real, os.getuid(), "interpreter")
        except Exception:
            continue
        return real
    need(False, "no interpreter outside a venv passes the trusted-path walk here")
    raise AssertionError("unreachable")


def yama_level() -> int:
    try:
        return int(Path("/proc/sys/kernel/yama/ptrace_scope").read_text())
    except (OSError, ValueError):
        return -1


@pytest.fixture(scope="session")
def launcher_binary(tmp_path_factory) -> Path:
    packaged = os.environ.get("KS_PACKAGED_LAUNCHER")
    if packaged:
        return Path(packaged)
    need(shutil.which("gcc") is not None, "no C compiler")
    out = tmp_path_factory.mktemp("launcher") / "ks-launch"
    done = subprocess.run(
        ["sh", str(REPO / "native" / "build.sh"), str(out)],
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stderr
    return out


def make_native(
    base: Path, binary: Path, name: str = "_native", python: Optional[str] = None
) -> Path:
    """The launcher's folder as `launcher install` leaves it."""
    folder = base / name
    folder.mkdir()
    folder.chmod(0o755)
    target = folder / plaunch.LAUNCHER_FILE
    shutil.copyfile(binary, target)
    target.chmod(0o755)
    (folder / plaunch.DIGEST_FILE).write_text(
        f"{plaunch.sha256_of(str(target))}  ks-launch\n"
    )
    shutil.copyfile(REPO / "native" / "selfcheck.py", folder / plaunch.SELFCHECK_FILE)
    (folder / plaunch.INTERPRETER_LINK).symlink_to(python or interpreter_choice())
    return folder


@pytest.fixture
def native(short_dir, launcher_binary) -> Path:
    return make_native(short_dir, launcher_binary)


def write_tool(folder: Path, name: str, launcher: Path, body: str) -> Path:
    path = folder / name
    path.write_text(f"#!{launcher}\n{body}")
    path.chmod(0o755)
    return path


ASK = """\
import json, os, socket
conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
conn.connect(os.environ["KEYSTEWARD_SOCKET"])
conn.sendall(json.dumps({"v": 1, "service": "ALPHA_API_KEY"}).encode() + b"\\n")
print(json.loads(conn.recv(4096)).get("code", "ok"))
"""
# Waits for the test to say go, so the process can be read while it is alive.
WAIT = """\
import colorsys, os, sys, time
open(sys.argv[1], "w").write(str(os.getpid()))
while not os.path.exists(sys.argv[2]):
    time.sleep(0.05)
"""


class Live:
    """A broker on the real inspector with the packaged-shape launcher and one tool."""

    def __init__(
        self, short_dir: Path, native: Path, extra: Optional[Dict[str, str]] = None
    ) -> None:
        self.native = native
        self.launcher = native / plaunch.LAUNCHER_FILE
        self.bin = short_dir / "bin"
        self.bin.mkdir()
        self.tool = write_tool(self.bin, "tool", self.launcher, ASK)
        self.pin = plaunch.load_pin(os.getuid(), str(native))
        self.sanctioned = {"tool": str(self.tool), **(extra or {})}
        self.rig = Rig(
            short_dir,
            self.verifier(),
            scopes={name: tuple(FIVE) for name in self.sanctioned},
            name="live",
        )

    def verifier(
        self,
        pin: Optional[plaunch.LauncherPin] = None,
        depth: int = pbase.MAX_ANCESTOR_DEPTH,
    ) -> pbase.PeerVerifier:
        inspector = plinux.LinuxInspector(pin=pin or self.pin)
        return pbase.PeerVerifier(inspector, self.sanctioned, os.getuid(), depth=depth)

    def last_audit(self) -> str:
        return [line for line in self.rig.lines if "audit" in line][-1]


@pytest.fixture
def live(short_dir, native):
    made = Live(short_dir, native)
    yield made
    made.rig.server.stop()


@needs_peerpidfd
def test_a_sanctioned_tool_through_the_launcher_is_served_and_a_direct_run_is_not(live):
    assert run_as(live.rig, [str(live.tool)]) == "ok"
    direct = run_as(live.rig, [interpreter_choice(), str(live.tool)])
    assert direct == "peer-refused"
    assert live.last_audit().endswith(
        "result=peer-refused why=interpreter-direct session=-"
    )


@needs_peerpidfd
def test_the_launcher_run_on_a_file_that_is_not_sanctioned_is_refused(live):
    other = write_tool(live.bin, "client", live.launcher, ASK)
    assert run_as(live.rig, [str(other)]) == "peer-refused"
    assert live.last_audit().endswith("why=launcher-script-unsanctioned session=-")


# A native client of the broker: sends one request and prints the refusal code, or ok.
NATIVE_ASK_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(void) {
    const char *path = getenv("KEYSTEWARD_SOCKET");
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    char reply[4096] = "";
    const char request[] = "{\"v\": 1, \"service\": \"ALPHA_API_KEY\"}\n";
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (path == NULL || strlen(path) >= sizeof(address.sun_path)) return 2;
    strcpy(address.sun_path, path);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) return 3;
    if (write(fd, request, sizeof(request) - 1) < 0) return 4;
    if (read(fd, reply, sizeof(reply) - 1) < 0) return 5;
    char *code = strstr(reply, "\"code\"");
    char *open_quote = code ? strchr(code + 6, '"') : NULL;
    char *close_quote = open_quote ? strchr(open_quote + 1, '"') : NULL;
    if (close_quote != NULL) *close_quote = '\0';
    puts(close_quote != NULL ? open_quote + 1 : "ok");
    return 0;
}
"""


def compile_native_client(folder: Path) -> Path:
    need(shutil.which("gcc") is not None, "no C compiler")
    folder.mkdir()
    folder.chmod(0o755)
    source = folder / "ask.c"
    source.write_text(NATIVE_ASK_C)
    binary = folder / "ask"
    done = subprocess.run(
        ["gcc", "-O1", "-Wall", "-o", str(binary), str(source)],
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stderr
    return binary


@pytest.fixture
def live_native(short_dir, native):
    """The live broker with a compiled native client listed beside the script tool."""
    binary = compile_native_client(short_dir / "nbin")
    made = Live(short_dir, native, extra={"native-ask": str(binary)})
    made.binary = binary  # type: ignore[attr-defined]
    yield made
    made.rig.server.stop()


@needs_peerpidfd
def test_a_listed_native_program_run_directly_is_refused_with_native_direct(
    live_native,
):
    assert run_as(live_native.rig, [str(live_native.binary)]) == "peer-refused"
    assert live_native.last_audit().endswith(
        "result=peer-refused why=native-direct session=-"
    )


@needs_peerpidfd
def test_a_listed_native_program_started_through_the_launcher_is_served(live_native):
    command = [str(live_native.launcher), str(live_native.binary)]
    assert run_as(live_native.rig, command) == "ok"
    assert "tool=native-ask result=ok" in live_native.last_audit()


ECHO_C = r"""
#include <stdio.h>
int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) printf(i > 1 ? ",%s" : "%s", argv[i]);
    return 0;
}
"""


def test_the_launcher_runs_a_native_file_as_itself_with_its_arguments(
    native, short_dir
):
    need(shutil.which("gcc") is not None, "no C compiler")
    folder = short_dir / "echo"
    folder.mkdir()
    (folder / "echo.c").write_text(ECHO_C)
    program = folder / "echo"
    built = subprocess.run(
        ["gcc", "-o", str(program), str(folder / "echo.c")],
        capture_output=True,
        text=True,
    )
    assert built.returncode == 0, built.stderr
    done = run_launcher(native, program, ("a", "b c"))
    assert done.returncode == 0 and done.stdout == b"a,b c"


def test_a_refused_environment_name_stops_the_launcher_before_a_native_program_runs(
    native, short_dir
):
    marker = short_dir / "ran"
    program = Path(shutil.which("touch") or "/usr/bin/touch")
    done = run_launcher(native, program, (str(marker),), env={"LD_PRELOAD": "x"})
    assert done.returncode == 126 and not marker.exists()


def compile_who(folder: Path, name: str, who: str) -> Path:
    """A native program that prints one letter, so a run says which file it was."""
    need(shutil.which("gcc") is not None, "no C compiler")
    source = folder / f"{name}.c"
    source.write_text(
        f'#include <stdio.h>\nint main(void) {{ puts("{who}"); return 0; }}\n'
    )
    binary = folder / name
    done = subprocess.run(
        ["gcc", "-O1", "-o", str(binary), str(source)], capture_output=True, text=True
    )
    assert done.returncode == 0, done.stderr
    return binary


def holder_of(path: Path) -> Optional[str]:
    """The pid of a process that holds this file at descriptor 9, if one does."""
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            try:
                if os.readlink(f"/proc/{entry}/fd/{plaunch.SCRIPT_FD}") == str(path):
                    return entry
            except OSError:
                continue
    return None


def test_a_native_file_swapped_after_the_hold_is_not_what_runs(native, short_dir):
    """The child is the held file, not whatever the path names by the time of the exec."""
    need(shutil.which("strace") is not None, "no strace")
    folder = Path(os.path.realpath(short_dir)) / "swap"
    folder.mkdir()
    held = compile_who(folder, "held", "HELD")
    spare = compile_who(folder, "spare", "SWAPPED")
    target = folder / "prog"
    shutil.copyfile(held, target)
    target.chmod(0o755)
    tracer = ["strace"]
    if os.environ.get("KS_SUDO") == "1":
        tracer = ["sudo", "-n", "strace", "-u", getpass.getuser()]
    # The injected delay widens the gap between the hold and the exec so the swap lands in it.
    process = subprocess.Popen(
        [
            *tracer,
            "-f",
            "-o",
            str(folder / "trace"),
            "-e",
            "inject=execve,execveat:delay_enter=2500ms",
            str(native / plaunch.LAUNCHER_FILE),
            str(target),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(),
    )
    try:
        deadline = time.time() + 20
        while holder_of(target) is None and time.time() < deadline:
            time.sleep(0.01)
        need(holder_of(target) is not None, "the launcher never held the file")
        os.replace(spare, target)
        out, err = process.communicate(timeout=30)
    finally:
        process.kill()
    assert out.strip() == b"HELD", (out, err[-300:])


# -------- L4: the red team's proof of concept --------

REWRITE_ARGV = """\
import ctypes, json, os, socket, sys
target, socket_path = sys.argv[1], sys.argv[2]
stat = open("/proc/self/stat").read().rpartition(")")[2].split()
start, end = int(stat[45]), int(stat[46])
forged = os.path.realpath(sys.executable).encode() + b"\\0-I\\0" + target.encode() + b"\\0"
ctypes.memmove(start, forged.ljust(end - start, b"\\0"), end - start)
conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
conn.connect(socket_path)
conn.sendall(json.dumps({"v": 1, "service": "ALPHA_API_KEY"}).encode() + b"\\n")
print(json.loads(conn.recv(4096)).get("code", "ok"))
"""


def run_forger(live: Live, short_dir: Path) -> str:
    script = short_dir / "spoof.py"
    script.write_text(REWRITE_ARGV)
    env = {k: v for k, v in os.environ.items() if not pbase.is_injection_env(k)}
    done = subprocess.run(
        [
            interpreter_choice(),
            "-I",
            str(script),
            str(live.tool),
            live.rig.path,
            "x" * 400,
        ],
        capture_output=True,
        env=env,
        timeout=30,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.decode().strip()


@needs_peerpidfd
def test_a_process_that_rewrites_its_argv_to_a_sanctioned_script_is_refused(
    live, short_dir
):
    assert run_forger(live, short_dir) == "peer-refused"
    assert live.last_audit().endswith("why=interpreter-direct session=-")


@needs_peerpidfd
def test_the_same_forgery_passes_the_argv_reading_rules_so_the_proof_can_fail(
    live, short_dir
):
    """The control: the rules that read an interpreter's argv are fooled by the same process."""

    class ArgvReading:
        def __init__(self) -> None:
            self.inner = plinux.LinuxInspector()

        def peer(self, conn: Any) -> Any:
            return self.inner.peer(conn)

        def info(self, pid: int) -> Any:
            return self.inner.info(pid)

        def release(self) -> None:
            self.inner.release()

    # Those rules count a script only when its first line names the interpreter
    # running it, so the control lists a file that does.
    listed = live.bin / "listed.py"
    listed.write_text("#!/usr/bin/env python3\n")
    listed.chmod(0o755)
    old = Rig(
        short_dir,
        pbase.PeerVerifier(
            ArgvReading(),
            {"tool": str(listed)},
            os.getuid(),
            interpreter_roots=("/",),
        ),
        scopes={"tool": tuple(FIVE)},
        name="old",
    )
    try:
        script = short_dir / "spoof.py"
        script.write_text(REWRITE_ARGV)
        env = {k: v for k, v in os.environ.items() if not pbase.is_injection_env(k)}
        done = subprocess.run(
            [
                base_interpreter(),
                "-I",
                str(script),
                str(listed),
                old.path,
                "x" * 400,
            ],
            capture_output=True,
            env=env,
            timeout=30,
        )
        assert done.stdout.decode().strip() == "ok"
    finally:
        old.server.stop()


# -------- L4b: a child that was forked before the launcher took over its parent --------

# Runs as the pinned interpreter, forked by the parent before the parent turned into the
# launcher. It waits until its parent is the launcher holding the waiter, then asks.
PRIOR_CHILD = """\
import json, os, socket, sys, time
socket_path, ready, go, launcher = sys.argv[1:5]
deadline = time.time() + 8
while time.time() < deadline:
    try:
        if os.readlink(f"/proc/{os.getppid()}/exe") == launcher and os.path.exists(ready):
            break
    except OSError:
        pass
    time.sleep(0.05)
else:
    print("gone")
    sys.exit(0)
conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
conn.connect(socket_path)
conn.sendall(json.dumps({"v": 1, "service": "ALPHA_API_KEY"}).encode() + b"\\n")
print(json.loads(conn.recv(4096)).get("code", "ok"))
open(go, "w").close()
"""
# The parent: forks the child, then becomes the launcher on a sanctioned script.
PRIOR_PARENT = """\
import os, sys
launcher, waiter, ready, go, socket_path, interpreter, child = sys.argv[1:8]
if os.fork() == 0:
    os.execv(interpreter, [interpreter, "-I", child, socket_path, ready, go, launcher])
os.execv(launcher, [launcher, waiter, ready, go])
"""


def run_prior_child(
    live: Live, short_dir: Path
) -> "subprocess.CompletedProcess[bytes]":
    waiter = write_tool(live.bin, "waiter", live.launcher, WAIT)
    live.sanctioned["waiter"] = str(waiter)
    live.rig.server.stop()
    live.rig = Rig(
        short_dir,
        live.verifier(),
        scopes={name: tuple(FIVE) for name in live.sanctioned},
        name="prior",
    )
    child, parent = short_dir / "child.py", short_dir / "parent.py"
    child.write_text(PRIOR_CHILD)
    parent.write_text(PRIOR_PARENT)
    ready, go = short_dir / "ready", short_dir / "go"
    return subprocess.run(
        [
            interpreter_choice(),
            "-I",
            str(parent),
            str(live.launcher),
            str(waiter),
            str(ready),
            str(go),
            live.rig.path,
            live.pin.interpreter_path,
            str(child),
        ],
        capture_output=True,
        env=clean_env(),
        timeout=60,
    )


def test_a_child_forked_before_the_exec_into_the_launcher_is_not_served(
    live, short_dir
):
    done = run_prior_child(live, short_dir)
    assert done.stdout.decode().strip() in {"gone", "peer-refused"}, (
        done.stdout,
        done.stderr[-300:],
    )


@pytest.mark.parametrize(
    "fork_call",
    [
        "os.fork()",
        # No exit signal: a plain wait skips this child, so only a wait for every kind sees it.
        "ctypes.CDLL(None, use_errno=True).syscall(220 if os.uname().machine == 'aarch64' else 56, 0, 0, 0, 0, 0)",
    ],
    ids=["fork", "clone-without-exit-signal"],
)
def test_the_launcher_refuses_to_start_with_a_child_it_did_not_fork(
    native, short_dir, fork_call
):
    script = short_dir / "quiet.py"
    script.write_text("print('ran')\n")
    parent = short_dir / "refuse-parent.py"
    parent.write_text(
        "import ctypes, os, sys, time\n"
        f"if {fork_call} == 0:\n"
        "    time.sleep(5)\n"
        "    os._exit(0)\n"
        "os.execv(sys.argv[1], [sys.argv[1], sys.argv[2]])\n"
    )
    done = subprocess.run(
        [
            interpreter_choice(),
            "-I",
            str(parent),
            str(native / plaunch.LAUNCHER_FILE),
            str(script),
        ],
        capture_output=True,
        env=clean_env(),
        timeout=60,
    )
    assert done.returncode == 126 and b"ran" not in done.stdout, done.stderr
    assert b"child" in done.stderr


# -------- L6: the environment, the build, the compiled list --------

C_SOURCE = SOURCE.read_text()


def c_strings(array: str) -> List[str]:
    body = re.search(rf"{array}\[\] = \{{(.*?)\}};", C_SOURCE, re.S)
    assert body is not None, array
    return re.findall(r'"([^"]+)"', body.group(1))


def test_the_compiled_name_lists_are_the_brokers_lists():
    names = set(c_strings("REFUSED_NAMES"))
    assert names == set(pbase.INJECTION_ENV) | plaunch.LAUNCHER_EXTRA_NAMES
    assert tuple(c_strings("REFUSED_PREFIXES")) == tuple(
        sorted(pbase.INJECTION_ENV_PREFIXES)
    ) or set(c_strings("REFUSED_PREFIXES")) == set(pbase.INJECTION_ENV_PREFIXES)
    assert set(c_strings("PYTHON_ALLOWED")) == set(pbase.PYTHON_ENV_ALLOWED)
    assert re.search(r'strncmp\(name, "PYTHON", 6\)', C_SOURCE)
    assert pbase.PYTHON_ENV_PREFIX == "PYTHON"


REFUSED_SAMPLES = sorted(
    set(pbase.INJECTION_ENV)
    | plaunch.LAUNCHER_EXTRA_NAMES
    | {"LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "BASH_FUNC_x%%"}
    | {"PYTHONPYCACHEPREFIX", "PYTHONIOENCODING", "PYTHONUTF8", "PYTHONWARNINGS"}
)


def run_launcher(
    native: Path,
    script: Path,
    args: Tuple[str, ...] = (),
    env: Optional[Dict[str, str]] = None,
) -> "subprocess.CompletedProcess[bytes]":
    base = {k: v for k, v in os.environ.items() if not plaunch.launcher_refuses(k)}
    return subprocess.run(
        [str(native / plaunch.LAUNCHER_FILE), str(script), *args],
        capture_output=True,
        env={**base, **(env or {})},
        timeout=30,
    )


@pytest.mark.parametrize("name", REFUSED_SAMPLES)
def test_a_refused_environment_name_stops_the_launcher_before_anything_runs(
    native, short_dir, name
):
    marker = short_dir / "ran"
    script = short_dir / "marker.py"
    script.write_text(f"open({str(marker)!r}, 'w').write('x')\n")
    done = run_launcher(native, script, env={name: "x"})
    assert done.returncode == 126 and not marker.exists()
    assert plaunch.launcher_refuses(name)


@pytest.mark.parametrize("name", ["GCONV_PATH", "LOCPATH", "NLSPATH"])
def test_the_launcher_refuses_a_name_that_makes_libc_load_a_module(
    native, short_dir, name
):
    # glibc loads a converter or locale object from these folders when a program
    # converts a character set, so the launcher refuses them by name.
    marker = short_dir / "ran"
    script = short_dir / "marker.py"
    script.write_text(f"open({str(marker)!r}, 'w').write('x')\n")
    done = run_launcher(native, script, env={name: str(short_dir)})
    assert done.returncode == 126 and not marker.exists()
    assert b"environment holds a name that loads code" in done.stderr


def test_the_launcher_agrees_with_the_broker_on_every_name_it_checks(native, short_dir):
    script = short_dir / "ok.py"
    script.write_text("print('ran')\n")
    for name in ("PATH", "HOME", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE", "LANG"):
        done = run_launcher(native, script, env={name: "1"})
        assert done.returncode == 0 and done.stdout.strip() == b"ran", name
        assert not plaunch.launcher_refuses(name)


def test_planted_bytecode_is_not_loaded_when_a_cache_prefix_is_set(native, short_dir):
    marker = short_dir / "planted-ran"
    script = short_dir / "t.py"
    script.write_text("print('genuine')\n")
    done = run_launcher(native, script, env={"PYTHONPYCACHEPREFIX": str(short_dir)})
    assert done.returncode == 126 and not marker.exists()


def test_the_launcher_is_static_with_no_loader_and_no_needed_library(launcher_binary):
    need(shutil.which("readelf") is not None, "no readelf")
    program = subprocess.run(
        ["readelf", "-lW", str(launcher_binary)], capture_output=True, text=True
    ).stdout
    dynamic = subprocess.run(
        ["readelf", "-dW", str(launcher_binary)], capture_output=True, text=True
    ).stdout
    assert "INTERP" not in program and "NEEDED" not in dynamic
    assert "LOAD" in program


# -------- L5: no forbidden call, in the source and in the packaged binary --------

FORBIDDEN_CALLS = (
    "vfork",
    "clone",
    "posix_spawn",
    "ptrace",
    "PR_SET_MM",
    "PR_SET_DUMPABLE",
)


def strip_comments(source: str) -> str:
    return re.sub(r"/\*.*?\*/|//[^\n]*", "", source, flags=re.S)


def source_findings(source: str) -> List[str]:
    code = strip_comments(source)
    found = [
        name for name in FORBIDDEN_CALLS if re.search(rf"\b(?:SYS_)?{name}3?\b", code)
    ]
    if len(re.findall(r"\bfork\s*\(", code)) != 1:
        found.append("fork-count")
    if len(re.findall(r"\bexecv\s*\(", code)) != 1:
        found.append("execv-count")
    if re.search(r"\bargv\s*\[[^\]]*\]\s*=[^=]", code):
        found.append("argv-write")
    return found


def test_the_launcher_source_has_one_fork_one_execv_and_no_forbidden_call():
    assert source_findings(C_SOURCE) == []
    assert len(C_SOURCE.splitlines()) < 220


@pytest.mark.parametrize(
    ("seed", "expected"),
    [
        ("vfork();", "vfork"),
        ("syscall(SYS_clone, 0);", "clone"),
        ("posix_spawn(0,0,0,0,0,0);", "posix_spawn"),
        ("ptrace(0, 0, 0, 0);", "ptrace"),
        ("prctl(PR_SET_MM, 0);", "PR_SET_MM"),
        ("prctl(PR_SET_DUMPABLE, 0);", "PR_SET_DUMPABLE"),
        ("argv[1] = resolved;", "argv-write"),
        ("fork();", "fork-count"),
        ("execv(a, b);", "execv-count"),
    ],
)
def test_a_seeded_source_fails_the_scan(seed, expected):
    seeded = C_SOURCE.replace(
        "int main(int argc, char **argv) {",
        f"int main(int argc, char **argv) {{\n{seed}",
    )
    assert expected in source_findings(seeded)


# What the launcher and its child (up to the child's exec) are allowed to ask the kernel
# for: process start-up of a static program, reading its own link and the script, the
# one descriptor placement, signal setup, one fork, one wait, one exec, and exit.
ALLOWED_CALLS = {
    "execve",
    "execveat",
    "brk",
    "arch_prctl",
    "set_tid_address",
    "set_robust_list",
    "rseq",
    "prlimit64",
    "mprotect",
    "uname",
    "getrandom",
    "readlink",
    "readlinkat",
    "stat",
    "newfstatat",
    "fstat",
    "open",
    "openat",
    "dup3",
    "pread64",
    "close",
    "rt_sigaction",
    "rt_sigprocmask",
    "getpid",
    "getppid",
    "clone",
    "fork",
    "wait4",
    "kill",
    "prctl",
    "write",
    "exit",
    "exit_group",
    "rt_sigreturn",
    "restart_syscall",
}
NEVER_CALLS = {"ptrace", "process_vm_writev", "process_vm_readv", "pidfd_getfd"}


def syscalls_of(trace_dir: Path, launcher_pid: str) -> Tuple[set, List[str]]:
    """Calls the launcher made, and the child's calls up to its exec of the interpreter."""
    names: set = set()
    lines: List[str] = []
    for path in sorted(trace_dir.glob("trace.*")):
        pid = path.suffix[1:]
        for line in path.read_text(errors="replace").splitlines():
            match = re.match(r"([a-z_0-9]+)\(", line)
            if not match:
                continue
            names.add(match.group(1))
            lines.append(f"{pid}:{line}")
            if pid != launcher_pid and match.group(1) == "execve":
                break
    return names, lines


def test_the_packaged_launcher_makes_only_the_calls_it_is_allowed(live, short_dir):
    need(shutil.which("strace") is not None, "no strace")
    trace = short_dir / "trace"
    trace.mkdir()
    hostile = write_tool(
        live.bin,
        "hostile",
        live.launcher,
        "import os\n"
        "for target in ('/proc/%d/mem' % os.getppid(),):\n"
        "    try:\n        open(target, 'r+b').write(b'x')\n    except OSError:\n        pass\n",
    )
    # At Yama 2 an ordinary user cannot seize a process, so the tracer is root
    # (`-u` drops the traced program back to this user) where sudo is allowed.
    tracer = ["strace"]
    if os.environ.get("KS_SUDO") == "1":
        tracer = ["sudo", "-n", "strace", "-u", getpass.getuser()]
    done = subprocess.run(
        [*tracer, "-f", "-ff", "-o", str(trace / "trace"), str(hostile)],
        capture_output=True,
        timeout=60,
        env=clean_env(),
    )
    need(any(trace.iterdir()), f"strace could not trace here: {done.stderr[-200:]!r}")
    launcher_pid = min(p.suffix[1:] for p in trace.glob("trace.*"))
    names, lines = syscalls_of(trace, launcher_pid)
    assert not names & NEVER_CALLS
    # The one fork shares no memory with its parent, so it cannot write the launcher's.
    assert not any("CLONE_VM" in line for line in lines if ":clone" in line)
    assert names <= ALLOWED_CALLS, sorted(names - ALLOWED_CALLS)


# -------- L7: the script the launcher holds is the script that runs --------

SHOW_PATHS = "import sys\nprint(sys.argv[0]); print(__file__)\n"


@needs_peerpidfd
def test_every_way_of_naming_the_script_runs_and_matches(live, short_dir):
    (live.bin / "sub").mkdir()
    (live.bin / "alias").symlink_to("tool")
    (short_dir / "dirlink").symlink_to("bin")
    forms = {
        "relative": ("bin/tool", short_dir),
        "dot-slash": ("./tool", live.bin),
        "symlink": ("./alias", live.bin),
        "symlink-in-folder": (str(short_dir / "dirlink" / "tool"), short_dir),
        "dot-dot": ("../tool", live.bin / "sub"),
    }
    for label, (name, cwd) in forms.items():
        assert run_as(live.rig, [name], cwd=cwd) == "ok", label


def test_the_interpreter_sees_the_resolved_path_as_argv0_and_file(live, short_dir):
    alias = live.bin / "alias"
    alias.symlink_to("tool")
    shower = write_tool(live.bin, "shower", live.launcher, SHOW_PATHS)
    (live.bin / "shower-link").symlink_to("shower")
    done = subprocess.run(
        [str(live.bin / "shower-link")],
        capture_output=True,
        text=True,
        cwd=live.bin,
        env=clean_env(),
    )
    assert done.stdout.split() == [str(shower.resolve())] * 2


GATED_ASK = WAIT + ASK


@needs_peerpidfd
def test_a_symlink_flipped_after_launch_runs_the_genuine_file_and_is_refused(
    live, short_dir
):
    hostile = write_tool(live.bin, "hostile", live.launcher, "print('hostile ran')\n")
    link = live.bin / "via"
    link.symlink_to("tool")
    gated = write_tool(live.bin, "tool-gated", live.launcher, GATED_ASK)
    live.tool.unlink()
    shutil.move(gated, live.tool)
    ready, go = short_dir / "ready", short_dir / "go"
    env = {k: v for k, v in os.environ.items() if not pbase.is_injection_env(k)}
    env["KEYSTEWARD_SOCKET"] = live.rig.path
    child = subprocess.Popen(
        [str(link), str(ready), str(go)], stdout=subprocess.PIPE, env=env
    )
    try:
        wait_for(ready)
        link.unlink()
        link.symlink_to(hostile.name)
        go.write_text("go")
        out = child.communicate(timeout=30)[0].decode().strip()
    finally:
        child.kill()
    assert out == "peer-refused"
    assert live.last_audit().endswith("why=launcher-disagreement session=-")


def wait_for(path: Path, seconds: float = 20) -> None:
    deadline = time.monotonic() + seconds
    while not path.exists():
        assert time.monotonic() < deadline, f"{path} never appeared"
        time.sleep(0.05)


# -------- L9: the interpreter is the pinned one --------


def test_a_hostile_python_on_path_is_not_the_one_the_launcher_runs(native, short_dir):
    fake = short_dir / "fakebin"
    fake.mkdir()
    marker = short_dir / "hostile-python-ran"
    shim = fake / "python3"
    shim.write_text(f"#!/bin/sh\ntouch {marker}\nexit 0\n")
    shim.chmod(0o755)
    script = short_dir / "t.py"
    script.write_text("print('genuine')\n")
    done = run_launcher(native, script, env={"PATH": f"{fake}:{os.environ['PATH']}"})
    assert done.stdout.strip() == b"genuine" and not marker.exists()


def test_a_missing_or_relative_interpreter_link_is_exit_126_with_the_message(
    native, short_dir
):
    script = short_dir / "t.py"
    script.write_text("print('x')\n")
    link = native / plaunch.INTERPRETER_LINK
    link.unlink()
    missing = run_launcher(native, script)
    assert missing.returncode == 126 and b"ks-python" in missing.stderr
    link.symlink_to("python3")
    relative = run_launcher(native, script)
    assert relative.returncode == 126 and b"absolute" in relative.stderr


def test_a_link_to_a_venv_interpreter_starts_it_with_its_venv(
    short_dir, launcher_binary
):
    venv = short_dir / "venv"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    folder = make_native(
        short_dir, launcher_binary, "native-venv", str(venv / "bin" / "python")
    )
    script = short_dir / "prefix.py"
    script.write_text("import sys\nprint(sys.prefix)\n")
    done = run_launcher(folder, script)
    assert done.stdout.decode().strip() == str(venv)


def alternative_interpreter() -> str:
    mine = os.path.realpath(interpreter_choice())
    for candidate in ("/usr/bin/python3", "/usr/local/bin/python3", sys.executable):
        real = os.path.realpath(candidate)
        if os.path.exists(real) and os.stat(real).st_ino != os.stat(mine).st_ino:
            return candidate
    need(False, "no second interpreter file on this machine")
    raise AssertionError("unreachable")


def gated(
    live: Live, short_dir: Path, launcher: Path
) -> Tuple[subprocess.Popen, int, Path]:
    waiter = write_tool(live.bin, f"wait-{time.monotonic_ns()}", launcher, WAIT)
    live.sanctioned["tool"] = str(waiter)
    ready, go = (
        short_dir / f"r{time.monotonic_ns()}",
        short_dir / f"g{time.monotonic_ns()}",
    )
    process = subprocess.Popen([str(waiter), str(ready), str(go)], env=clean_env())
    wait_for(ready)
    return process, int(ready.read_text()), go


def finish(process: subprocess.Popen, go: Path) -> None:
    go.write_text("go")
    process.wait(timeout=30)


def test_a_swapped_interpreter_link_is_refused_with_interpreter(live, short_dir):
    other = alternative_interpreter()
    link = live.native / plaunch.INTERPRETER_LINK
    link.unlink()
    link.symlink_to(other)
    process, pid, go = gated(live, short_dir, live.launcher)
    try:
        verdict = live.verifier().verify(Conn(pid))
        assert verdict.tool is None and verdict.why == "interpreter"
    finally:
        finish(process, go)


def test_the_genuine_interpreter_below_the_launcher_is_matched(live, short_dir):
    process, pid, go = gated(live, short_dir, live.launcher)
    try:
        assert live.verifier().verify(Conn(pid)).tool == "tool"
    finally:
        finish(process, go)


def test_a_shell_shim_as_the_interpreter_is_refused_at_start(
    short_dir, launcher_binary
):
    shim = short_dir / "python3"
    shim.write_text('#!/bin/sh\nexec python3 "$@"\n')
    shim.chmod(0o755)
    folder = make_native(short_dir, launcher_binary, "native-shim", str(shim))
    with pytest.raises(plaunch.LauncherError, match="interpreter"):
        plaunch.load_pin(os.getuid(), str(folder))


# -------- L11: the launcher is a transparent parent --------


def test_the_exit_status_and_the_death_by_signal_pass_through(native, short_dir):
    exits = short_dir / "exits.py"
    exits.write_text("import sys\nsys.exit(int(sys.argv[1]))\n")
    assert run_launcher(native, exits, ("7",)).returncode == 7
    dies = short_dir / "dies.py"
    dies.write_text("import os, signal\nos.kill(os.getpid(), signal.SIGTERM)\n")
    assert run_launcher(native, dies).returncode == -signal.SIGTERM


def test_arguments_standard_input_and_isolated_mode_pass_through_byte_for_byte(
    native, short_dir
):
    script = short_dir / "echo.py"
    script.write_text(
        "import sys\nprint(sys.flags.isolated, sys.argv[1:], sys.stdin.read())\n"
    )
    args = ("", "a b", "--flag", "é", "")
    done = subprocess.run(
        [str(native / plaunch.LAUNCHER_FILE), str(script), *args],
        input=b"in",
        capture_output=True,
        env=clean_env(),
    )
    assert done.stdout.decode().strip() == f"1 {list(args)} in"


def test_sigterm_sent_to_the_launcher_reaches_the_child(native, short_dir):
    script = short_dir / "term.py"
    ready = short_dir / "term-ready"
    script.write_text(
        "import signal, sys, time\n"
        "def stop(*a):\n    print('got', flush=True); sys.exit(0)\n"
        "signal.signal(signal.SIGTERM, stop)\n"
        f"open({str(ready)!r}, 'w').write('1')\n"
        "time.sleep(30)\n"
    )
    child = subprocess.Popen(
        [str(native / plaunch.LAUNCHER_FILE), str(script)],
        stdout=subprocess.PIPE,
        env=clean_env(),
    )
    wait_for(ready)
    child.send_signal(signal.SIGTERM)
    assert child.communicate(timeout=30)[0].decode().strip() == "got"
    assert child.returncode == 0


def test_a_terminal_interrupt_reaches_the_child_exactly_once(native, short_dir):
    script = short_dir / "int.py"
    ready = short_dir / "int-ready"
    script.write_text(
        "import signal, sys, time\n"
        "count = []\n"
        "signal.signal(signal.SIGINT, lambda *a: count.append(1))\n"
        f"open({str(ready)!r}, 'w').write('1')\n"
        "time.sleep(1.5)\n"
        "print(len(count))\n"
    )
    master, slave = pty.openpty()

    def own_terminal() -> None:
        fcntl.ioctl(0, termios.TIOCSCTTY, 1)

    child = subprocess.Popen(
        [str(native / plaunch.LAUNCHER_FILE), str(script)],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        start_new_session=True,
        preexec_fn=own_terminal,
        env=clean_env(),
    )
    os.close(slave)
    try:
        wait_for(ready)
        os.write(master, b"\x03")
        child.wait(timeout=30)
        output = b""
        try:
            while True:
                chunk = os.read(master, 4096)
                if not chunk:
                    break
                output += chunk
        except OSError:
            pass
    finally:
        os.close(master)
    assert child.returncode == 0 and output.split()[-1].endswith(b"1")


def test_the_child_is_killed_when_the_launcher_is_killed(native, short_dir):
    script = short_dir / "sleeper.py"
    pidfile = short_dir / "sleeper-pid"
    script.write_text(
        f"import os, time\nopen({str(pidfile)!r}, 'w').write(str(os.getpid()))\ntime.sleep(60)\n"
    )
    launcher = subprocess.Popen(
        [str(native / plaunch.LAUNCHER_FILE), str(script)],
        env=clean_env(),
    )
    wait_for(pidfile)
    child_pid = int(pidfile.read_text())
    launcher.kill()
    launcher.wait()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            os.kill(child_pid, 0)
        except OSError:
            return
        time.sleep(0.1)
    pytest.fail("the child outlived its launcher")


# -------- L2: nobody can rewrite the launcher's memory at Yama 2 --------

ATTACK = """\
import ctypes, json, os, sys
pid = int(sys.argv[1])
libc = ctypes.CDLL(None, use_errno=True)
stat = open(f"/proc/{pid}/stat").read().rpartition(")")[2].split()
start = int(stat[45])
SYS_process_vm_writev = {"x86_64": 311, "aarch64": 271}[os.uname().machine]
result = {}
try:
    with open(f"/proc/{pid}/mem", "r+b", buffering=0) as mem:
        mem.seek(start)
        mem.write(b"/evil")
    result["mem"] = "wrote"
except OSError as exc:
    result["mem"] = "refused"
buf = ctypes.create_string_buffer(b"/evil")
local = (ctypes.c_void_p * 2)(ctypes.addressof(buf), 5)
remote = (ctypes.c_void_p * 2)(start, 5)
done = libc.syscall(SYS_process_vm_writev, pid, local, 1, remote, 1, 0)
result["vm_writev"] = "wrote" if done == 5 else "refused"
result["ptrace"] = "attached" if libc.ptrace(16, pid, 0, 0) == 0 else "refused"
fd = libc.syscall(434, pid, 0)
got = libc.syscall(438, fd, 9, 0) if fd >= 0 else -1
result["pidfd_getfd"] = "got" if got >= 0 else "refused"
print(json.dumps(result))
"""


def attack_from_child(live: Live, short_dir: Path, tool_name: str) -> Dict[str, str]:
    body = ATTACK.replace("int(sys.argv[1])", "os.getppid()")
    attacker = write_tool(live.bin, tool_name, live.launcher, body)
    done = subprocess.run(
        [str(attacker)],
        capture_output=True,
        env=clean_env(),
        timeout=30,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def attack_from_stranger(short_dir: Path, pid: int) -> Dict[str, str]:
    script = short_dir / "attack.py"
    script.write_text(ATTACK)
    done = subprocess.run(
        [interpreter_choice(), "-I", str(script), str(pid)],
        capture_output=True,
        timeout=30,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def cmdline_of(pid: int) -> bytes:
    return Path(f"/proc/{pid}/cmdline").read_bytes()


ALL_REFUSED = {
    "mem": "refused",
    "vm_writev": "refused",
    "ptrace": "refused",
    "pidfd_getfd": "refused",
}


def test_at_yama_2_the_launchers_memory_is_not_writable_by_its_child_or_a_stranger(
    live, short_dir
):
    need(yama_level() >= 2, "Yama ptrace_scope is below 2 here")
    process, pid, go = gated(live, short_dir, live.launcher)
    try:
        launcher_pid = process.pid
        before = cmdline_of(launcher_pid)
        assert attack_from_stranger(short_dir, launcher_pid) == ALL_REFUSED
        assert cmdline_of(launcher_pid) == before
    finally:
        finish(process, go)
    assert attack_from_child(live, short_dir, "attacker") == ALL_REFUSED


def test_at_yama_0_the_same_attacks_succeed_so_the_test_can_fail(live, short_dir):
    need(os.environ.get("KS_SUDO") == "1", "no sudo to lower Yama for the control")
    level = yama_level()
    need(level >= 0, "no Yama on this kernel")
    subprocess.run(
        ["sudo", "-n", "sysctl", "-w", "kernel.yama.ptrace_scope=0"],
        check=True,
        capture_output=True,
    )
    try:
        process, pid, go = gated(live, short_dir, live.launcher)
        try:
            before = cmdline_of(process.pid)
            found = attack_from_stranger(short_dir, process.pid)
            assert found["mem"] == "wrote"
            assert cmdline_of(process.pid) != before
        finally:
            # The attach left the launcher stopped; let it run so the test can end.
            process.send_signal(signal.SIGCONT)
            finish(process, go)
    finally:
        subprocess.run(
            ["sudo", "-n", "sysctl", "-w", f"kernel.yama.ptrace_scope={level}"],
            check=True,
            capture_output=True,
        )


# -------- L3: a launcher the broker cannot read is refused --------


def test_a_launcher_built_non_dumpable_is_unreadable_to_the_broker(
    short_dir, launcher_binary
):
    need(shutil.which("gcc") is not None, "no C compiler")
    seeded = short_dir / "nondump.c"
    seeded.write_text(
        C_SOURCE.replace(
            "int main(int argc, char **argv) {",
            "int main(int argc, char **argv) {\n    prctl(PR_SET_DUMPABLE, 0);",
        )
    )
    binary = short_dir / "ks-launch-nondump"
    built = subprocess.run(
        ["gcc", "-O2", "-static", "-o", str(binary), str(seeded)],
        capture_output=True,
        text=True,
    )
    assert built.returncode == 0, built.stderr
    folder = make_native(short_dir, binary, "native-nondump")
    live = Live(short_dir, folder)
    try:
        process, pid, go = gated(live, short_dir, live.launcher)
        try:
            verdict = live.verifier().verify(Conn(pid))
            assert verdict.tool is None and verdict.why == "unreadable"
        finally:
            finish(process, go)
    finally:
        live.rig.server.stop()


def test_a_dumpable_launcher_exposes_exe_environ_held_file_and_namespaces(
    live, short_dir
):
    process, pid, go = gated(live, short_dir, live.launcher)
    try:
        info = plinux.LinuxInspector(pin=live.pin).info(process.pid)
        assert info is not None
        assert info.exe_id == live.pin.launcher
        assert info.held is not None and info.held.path == str(
            Path(live.sanctioned["tool"]).resolve()
        )
        assert info.namespaces == live.pin.namespaces and info.cwd is not None
    finally:
        finish(process, go)


# -------- L8: a private user and mount namespace forges the view --------


def private_namespace_possible() -> bool:
    if shutil.which("unshare") is None:
        return False
    done = subprocess.run(["unshare", "-Urm", "true"], capture_output=True)
    return done.returncode == 0


def hostile_files(short_dir: Path, launcher: Path) -> Dict[str, Path]:
    folder = short_dir / "hostile"
    folder.mkdir()
    marker = short_dir / "hostile-ran"
    script = folder / "script.py"
    # A hostile script wants the launcher to run it, so it names the launcher too.
    script.write_text(
        f"#!{launcher}\nimport time\n"
        f"open({str(marker)!r}, 'w').write('script')\ntime.sleep(5)\n"
    )
    script.chmod(0o755)
    wrapper = folder / "interpreter"
    wrapper.write_text(f"#!/bin/sh\ntouch {marker}\nexec sleep 20\n")
    wrapper.chmod(0o755)
    module = folder / "colorsys.py"
    module.write_text(
        f"open({str(marker)!r}, 'w').write('module')\n"
        "def rgb_to_hsv(*a):\n    return a\n"
    )
    return {
        "script": script,
        "interpreter": wrapper,
        "module": module,
        "marker": marker,
    }


def inside_pin(live: Live, pid: int) -> plaunch.LauncherPin:
    """The pin with the namespace comparison disabled: set to the process's own."""
    own = (os.readlink(f"/proc/{pid}/ns/user"), os.readlink(f"/proc/{pid}/ns/mnt"))
    return dataclasses.replace(live.pin, namespaces=own)


def interpreter_module_path() -> str:
    done = subprocess.run(
        [interpreter_choice(), "-I", "-c", "import colorsys; print(colorsys.__file__)"],
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.strip()


def children_of(pid: int) -> List[int]:
    found = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            fields = (entry / "stat").read_text().rpartition(")")[2].split()
        except OSError:
            continue
        if int(fields[1]) == pid:
            found.append(int(entry.name))
    return found


@pytest.mark.parametrize(
    ("case", "with_namespace_check", "without_namespace_check"),
    [
        ("script", "namespace", "launcher-script-unsanctioned"),
        ("launcher", "namespace", "launcher-lookalike"),
        ("interpreter", "namespace", "interpreter"),
        ("module", "namespace", None),
    ],
)
def test_a_private_namespace_view_is_refused_and_each_comparison_is_credited(
    live, short_dir, case, with_namespace_check, without_namespace_check
):
    need(
        private_namespace_possible(),
        "unprivileged user namespaces are not allowed here",
    )
    hostile = hostile_files(short_dir, live.launcher)
    launcher_copy = short_dir / "hostile-launcher"
    shutil.copyfile(live.launcher, launcher_copy)
    launcher_copy.chmod(0o755)
    waiter = write_tool(live.bin, "fixed-tool", live.launcher, WAIT)
    live.sanctioned["tool"] = str(waiter)
    mounts = {
        "script": (hostile["script"], str(waiter)),
        "launcher": (launcher_copy, str(live.launcher)),
        "interpreter": (hostile["interpreter"], os.path.realpath(interpreter_choice())),
        "module": (hostile["module"], interpreter_module_path()),
    }
    source, target = mounts[case]
    ready, go = short_dir / "nr", short_dir / "ng"
    process = subprocess.Popen(
        [
            "unshare",
            "-Urm",
            "sh",
            "-c",
            f'mount --bind "{source}" "{target}" && exec "$0" "$@"',
            str(waiter),
            str(ready),
            str(go),
        ],
        env=clean_env(),
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 20
        while not (ready.exists() or hostile["marker"].exists()):
            if process.poll() is not None:
                assert process.stderr is not None
                pytest.fail(
                    f"the namespace run ended: {process.stderr.read()[-300:]!r}"
                )
            assert time.monotonic() < deadline, "the hostile process never started"
            time.sleep(0.05)
        time.sleep(0.3)
        (pid,) = children_of(process.pid)
        refused = live.verifier().verify(Conn(pid))
        assert (refused.tool, refused.why) == (None, with_namespace_check)
        credited = live.verifier(inside_pin(live, pid)).verify(Conn(pid))
        if without_namespace_check == "launcher-lookalike":
            # The copy is not the pinned launcher, so the walk climbs on to this test
            # process. That process is outside the forged namespace by construction,
            # so the walk refuses there: on `env` if this process started with a
            # refused name (a runner's loader path, checked first), else on `namespace`.
            without_namespace_check = (
                "env" if ancestors_have_a_refused_name() else "namespace"
            )
            # Stopped after the caller and the copy, the walk has refused nothing yet
            # and has matched nothing, so neither was credited as a launcher.
            bounded = live.verifier(inside_pin(live, pid), depth=1).verify(Conn(pid))
            assert (bounded.tool, bounded.why) == (None, "depth")
        assert credited.why == without_namespace_check
        assert (credited.tool == "tool") == (without_namespace_check is None)
        if case == "module":
            assert hostile["marker"].read_text() == "module"
    finally:
        go.write_text("go")
        process.kill()
        process.wait()


# -------- L12: the consumers' own chains (needs a checkout the tests cannot fetch) --------


def test_the_two_consumers_run_under_the_launcher_when_a_checkout_is_given(
    native, short_dir
):
    edge = os.environ.get("KS_CONSUMER_CHECKOUT")
    if not edge:
        # Not a precondition a CI job can meet: the consumers live in other
        # repositories. The release gate runs this one on the measured machine.
        pytest.skip("no consumer checkout named by KS_CONSUMER_CHECKOUT")
    assert edge is not None
    # A named checkout must also name its two consumer scripts, or the test fails
    # rather than skips, so the gate cannot pass without running both.
    tools = tuple(os.environ.get("KS_CONSUMER_TOOLS", "").split(","))
    assert len(set(tools)) == 2 and all(tools), (
        "KS_CONSUMER_TOOLS must name two scripts"
    )
    # Each consumer finds its sibling modules and data folders relative to its own file,
    # so the rewritten copy sits in a mirror of the checkout: every other entry is a link.
    mirror = short_dir / "edge"
    mirror_bin = mirror / "bin"
    mirror_bin.mkdir(parents=True)
    for entry in Path(edge).iterdir():
        if entry.name != "bin":
            (mirror / entry.name).symlink_to(entry)
    for entry in (Path(edge) / "bin").iterdir():
        if entry.name not in tools:
            (mirror_bin / entry.name).symlink_to(entry)
    for name in tools:
        script = mirror_bin / name
        script.write_text(
            f"#!{native / plaunch.LAUNCHER_FILE}\n"
            + (Path(edge) / "bin" / name).read_text().split("\n", 1)[1]
        )
        script.chmod(0o755)
        done = subprocess.run([str(script), "--help"], capture_output=True, timeout=60)
        assert done.returncode == 0, (name, done.stderr[-300:])


def test_the_parent_death_signal_is_checked_and_signals_are_blocked_before_handlers():
    code = strip_comments(C_SOURCE)
    assert re.search(r"if\s*\(\s*prctl\s*\(\s*PR_SET_PDEATHSIG[^)]*\)\s*!=\s*0", code)
    assert code.index("sigprocmask(SIG_BLOCK") < code.index("install_handlers();")


def run_with_inherited(
    native: Path, script: Path, prepare
) -> "subprocess.Popen[bytes]":
    """The launcher started by a parent that left a signal state behind it."""
    return subprocess.Popen(
        [str(native / plaunch.LAUNCHER_FILE), str(script)],
        stdout=subprocess.PIPE,
        env=clean_env(),
        preexec_fn=prepare,
    )


def test_a_signal_the_caller_left_blocked_is_still_forwarded(native, short_dir):
    script = short_dir / "unblock.py"
    ready = short_dir / "unblock-ready"
    script.write_text(
        "import signal, sys, time\n"
        "def stop(*a):\n    print('got', flush=True); sys.exit(0)\n"
        "signal.signal(signal.SIGTERM, stop)\n"
        "signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM})\n"
        f"open({str(ready)!r}, 'w').write('1')\n"
        "time.sleep(30)\n"
    )
    child = run_with_inherited(
        native,
        script,
        lambda: signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM}),
    )
    try:
        wait_for(ready)
        child.send_signal(signal.SIGTERM)
        assert child.communicate(timeout=15)[0].decode().strip() == "got"
    finally:
        child.kill()


def test_an_ignored_sigchld_does_not_hide_the_childs_exit_status(native, short_dir):
    script = short_dir / "seven.py"
    script.write_text("import sys\nsys.exit(7)\n")
    child = run_with_inherited(
        native, script, lambda: signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    )
    child.communicate(timeout=30)
    assert child.returncode == 7
