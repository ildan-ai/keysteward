"""Who sent the message is who is judged: real processes on the real kernel."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Tuple

import pytest

from keysteward import audit
from keysteward.peer import base as pbase
from keysteward.peer import darwin as pdarwin
from mach_support import REPO, MachRig, permissive_client_argv
from old_names import OLD_VARIABLE_PREFIX
from test_broker import FIVE, SENTINEL, mac_only

pytestmark = [mac_only]

GOLDEN = json.loads((Path(__file__).parent / "golden" / "contract.json").read_text())
SRC = str(REPO / "src")

# The same shape the `live` fixture uses: the script's own check of the answer's
# token is replaced by a permissive one, because the subject here is who the
# service judges the sender to be. The folder inserted is the one that holds the
# package, because -I keeps PYTHONPATH out of the interpreter.
ASKER_BODY = f"""#!{sys.executable} -I
import sys
sys.path.insert(0, {SRC!r})
from keysteward import client_mach
client_mach.default_check = lambda: (lambda words: None)
try:
    client_mach.fetch("ALPHA_API_KEY")
    print("ok")
except RuntimeError as exc:
    text = str(exc)
    print(text[text.rfind("(") + 1 : -1] if text.endswith(")") else text)
"""

PRINTER_BODY = f"""#!{sys.executable} -I
import sys
print(sys.argv[1])
"""


def env_for(rig: Any) -> Dict[str, str]:
    """The test process's environment, retargeted at this rig.

    The broker's own names are dropped so the children find this rig and not a
    real one. The injection names are dropped for the same reason `run_as`
    drops them: the peer check reads the names the kernel keeps for a message
    sender and refuses the ones that can change what runs, and a child that
    inherited them could never be served at all.
    """
    env = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith(OLD_VARIABLE_PREFIX) and not pbase.is_injection_env(name)
    }
    env["KEYSTEWARD_SOCKET"] = rig.path
    return env


def run(argv: List[str], rig: Any) -> subprocess.CompletedProcess:
    """One child over the service, with its output captured as text."""
    return subprocess.run(
        argv, env=env_for(rig), capture_output=True, text=True, timeout=60
    )


@pytest.fixture
def world(short_dir: Path) -> Iterator[Tuple[Any, Path, Path]]:
    """A served service, two listed programs, on this kernel."""
    from keysteward.errors import BrokerError

    folder = short_dir / "bin"
    folder.mkdir()
    asker = folder / "asker"
    asker.write_text(ASKER_BODY)
    asker.chmod(0o755)
    printer = folder / "printer"
    printer.write_text(PRINTER_BODY)
    printer.chmod(0o755)
    verifier = pbase.PeerVerifier(
        pdarwin.DarwinInspector(),
        {"asker": str(asker), "printer": str(printer)},
        os.getuid(),
        interpreters=(sys.executable,),
        interpreter_roots=("/",),
    )
    try:
        rig = MachRig(
            short_dir,
            verifier=verifier,
            services=FIVE,
            scopes={"asker": tuple(FIVE), "printer": tuple(FIVE)},
            get_services=FIVE,
        )
    except BrokerError as exc:
        if "cannot register" in str(exc):
            pytest.skip("this session cannot register a Mach service name")
        raise
    try:
        yield rig, asker, printer
    finally:
        rig.stop()


def audit_lines(rig: Any) -> List[str]:
    return [line for line in rig.lines if line.startswith("audit ")]


def test_a_listed_program_asking_for_itself_is_served(world: Any) -> None:
    rig, asker, _printer = world
    done = run([str(asker)], rig)
    assert done.returncode == 0
    # The asker prints ok, never the value it was given.
    assert done.stdout == "ok\n"
    lines = audit_lines(rig)
    assert len(lines) == 1
    assert "tool=asker" in lines[0] and "result=ok" in lines[0]


def test_an_unlisted_process_asking_for_itself_is_refused(world: Any) -> None:
    rig, _asker, _printer = world
    done = run(permissive_client_argv("ALPHA_API_KEY"), rig)
    assert done.returncode == 11
    assert done.stderr == GOLDEN["client_lines"]["peer-refused"] + "\n"
    lines = audit_lines(rig)
    assert len(lines) == 1
    assert "tool=none" in lines[0] and "result=peer-refused" in lines[0]


def test_an_unlisted_process_running_a_listed_printer_is_judged_only_for_itself(
    world: Any,
) -> None:
    rig, _asker, printer = world
    code = (
        "import subprocess, sys\n"
        f"sys.path.insert(0, {SRC!r})\n"
        "from keysteward import client_mach\n"
        "client_mach.default_check = lambda: (lambda words: None)\n"
        f"done = subprocess.run([{str(printer)!r}, 'chosen-line'],"
        " capture_output=True, text=True)\n"
        "print(done.stdout, end='')\n"
        "try:\n"
        "    client_mach.fetch('ALPHA_API_KEY')\n"
        "except RuntimeError as exc:\n"
        "    print(str(exc), file=sys.stderr)\n"
    )
    done = run([sys.executable, "-I", "-c", code], rig)
    assert done.returncode == 0
    # The printing program printed the line it was given and nothing else.
    assert done.stdout == "chosen-line\n"
    # The process asked for itself and was refused like any unlisted process.
    assert GOLDEN["client_lines"]["peer-refused"] in done.stderr
    lines = audit_lines(rig)
    # One request was judged: the unlisted process's own. The printing program
    # sent none, so nothing was judged or logged for it.
    assert len(lines) == 1
    assert "tool=none" in lines[0] and "result=peer-refused" in lines[0]
    assert all("tool=printer" not in line for line in rig.lines)
    everything = done.stdout + done.stderr + "\n".join(rig.lines)
    everything += repr(rig.table) + repr(rig.server)
    assert SENTINEL not in everything


def test_the_sentinel_appears_nowhere_after_the_refusals(
    world: Any, tmp_path: Path
) -> None:
    rig, asker, _printer = world
    served = run([str(asker)], rig)
    refused = run(permissive_client_argv("ALPHA_API_KEY"), rig)
    # The stand-in value the one served request carried, in every form a log
    # or an output could hold it.
    value = f"{SENTINEL}-ALPHA_API_KEY"
    forms = (
        SENTINEL,
        value,
        base64.b64encode(value.encode()).decode(),
        value.encode().hex(),
        value.encode().hex().upper(),
    )
    everything = "\n".join(rig.lines)
    everything += served.stdout + served.stderr
    everything += refused.stdout + refused.stderr
    # The status file the service writes holds names and counts, never a value.
    status = tmp_path / "status"
    beat = audit.beat_writer(
        str(status), time.time, rig.table.names, lambda: time.time() + 60
    )
    beat()
    everything += status.read_text()
    for form in forms:
        assert form not in everything
    # The listed program's own stdout is ok, never the value.
    assert served.stdout == "ok\n"
    assert served.returncode == 0
    assert refused.returncode == 11
    assert refused.stderr == GOLDEN["client_lines"]["peer-refused"] + "\n"
