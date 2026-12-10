"""The two sessions: a stand-in daemon in the login session and in a Background job.

Real-machine measurements, run only with KS_MEASURE=1.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, Iterator, List, Tuple

import pytest

from keysteward import mach
from mach_support import REPO, RawClient, permissive_client_argv, record_broker
from session_support import (
    HOLD,
    LOOK,
    PROBE,
    Instance,
    Script,
    left_over_labels,
    python_argv,
    session_name,
)
from test_broker import SENTINEL, mac_only
from test_mach_identity import ASKER_BODY, GOLDEN, PRINTER_BODY

pytestmark = [
    mac_only,
    pytest.mark.skipif(
        os.environ.get("KS_MEASURE") != "1", reason="operator measurement"
    ),
]
SRC = str(REPO / "src")
SESSIONS = {"aqua": "Aqua", "background": "Background"}

# A clean interpreter that tries the two client paths against a service whose
# name is held by a process the client cannot identify as the broker.
CLIENT_CHECK = """
import sys
sys.path.insert(0, "SRC_PATH")
from keysteward import client_mach
actions = (
    (
        "get",
        lambda: client_mach.fetch(
            "ALPHA_API_KEY", check=client_mach.default_check()
        ),
    ),
    (
        "request",
        lambda: client_mach.open_request(
            b"{}\\n", b"body", check=client_mach.default_check()
        ),
    ),
)
for label, call in actions:
    try:
        call()
        print(label + " served")
    except RuntimeError as exc:
        print(label + " refused " + str(exc).splitlines()[0])
"""


@pytest.fixture(params=["aqua", "background"])
def mode(request: Any) -> str:
    if request.param == "aqua" and session_name() != "Aqua":
        pytest.skip("this process is not in the login session")
    return request.param


@pytest.fixture
def scripts() -> Iterator[List[Script]]:
    made: List[Script] = []
    try:
        yield made
    finally:
        for script in reversed(made):
            script.close()


@pytest.fixture
def world(
    short_dir: Path, mode: str, scripts: List[Script]
) -> Iterator[Tuple[Instance, Path, Path, Script]]:
    folder = short_dir / "bin"
    folder.mkdir()
    asker = folder / "asker"
    asker.write_text(ASKER_BODY)
    asker.chmod(0o755)
    printer = folder / "printer"
    printer.write_text(PRINTER_BODY)
    printer.chmod(0o755)
    instance = Instance(short_dir, {"asker": asker, "printer": printer})
    daemon = instance.daemon(mode)
    scripts.append(daemon)
    if not instance.wait_serving():
        pytest.fail(
            "the daemon did not serve: " + daemon.output() + instance.log_text()
        )
    yield instance, asker, printer, daemon


def run(argv: List[str], instance: Instance) -> subprocess.CompletedProcess:
    return subprocess.run(
        argv, env=instance.client_env(), capture_output=True, text=True, timeout=60
    )


def audit_lines(instance: Instance) -> List[str]:
    return [line for line in instance.log_text().splitlines() if "audit " in line]


def test_a_daemon_registers_its_name_in_each_session(
    world: Any, mode: str, scripts: List[Script], short_dir: Path
) -> None:
    instance, _asker, _printer, _daemon = world
    client = RawClient(mach.service_name(instance.path))
    try:
        assert client.hello() == {"ok": True, "v": 3}
    finally:
        client.close()
    probe = Script(mode, short_dir, "probe", python_argv(PROBE))
    scripts.append(probe)
    assert probe.wait()
    report = json.loads(probe.output().strip().splitlines()[-1])
    print("registration", mode, report)
    assert report["session"] == SESSIONS[mode]
    assert report["check_in_kr"] == 0
    assert report["register_kr"] == 0
    assert report["look_up_kr"] == [0, 0]


def test_the_identity_rules_hold_in_each_session(world: Any, mode: str) -> None:
    instance, asker, printer, _daemon = world
    served = run([str(asker)], instance)
    assert served.returncode == 0
    assert served.stdout == "ok\n"
    refused = run(permissive_client_argv("ALPHA_API_KEY"), instance)
    assert refused.returncode == GOLDEN["client_exit_codes"]["refused"]
    assert refused.stderr == GOLDEN["client_lines"]["peer-refused"] + "\n"
    # The same shape test_mach_identity uses: an unlisted process runs the
    # listed printing program and then asks for itself.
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
    done = run([sys.executable, "-I", "-c", code], instance)
    assert done.returncode == 0
    assert done.stdout == "chosen-line\n"
    assert GOLDEN["client_lines"]["peer-refused"] in done.stderr
    lines = audit_lines(instance)
    assert len(lines) == 3
    asker_lines = [line for line in lines if "tool=asker" in line]
    assert len(asker_lines) == 1 and "result=ok" in asker_lines[0]
    none_lines = [
        line for line in lines if "tool=none" in line and "result=peer-refused" in line
    ]
    assert len(none_lines) == 2
    assert all("tool=printer" not in line for line in lines)
    everything = (
        served.stdout
        + served.stderr
        + refused.stdout
        + refused.stderr
        + done.stdout
        + done.stderr
        + instance.log_text()
        + instance.status.read_text()
    )
    assert SENTINEL not in everything
    print("identity", mode, len(lines), "audit lines")


def test_a_squatter_is_refused_in_each_session(
    short_dir: Path, mode: str, scripts: List[Script]
) -> None:
    folder = short_dir / "bin"
    folder.mkdir()
    asker = folder / "asker"
    asker.write_text(ASKER_BODY)
    asker.chmod(0o755)
    instance = Instance(short_dir, {"asker": asker})
    name = mach.service_name(instance.path)
    stop = short_dir / "stop"
    record = short_dir / "record"
    holder = Script(
        mode, short_dir, "holder", python_argv(HOLD, name, str(stop), str(record))
    )
    scripts.append(holder)
    assert holder.wait_for("up")
    holder_pid = int(holder.output().split()[1])
    daemon = instance.daemon(mode)
    scripts.append(daemon)
    assert daemon.wait()
    log = instance.log_text()
    assert f"another process holds the service name {name}" in log
    assert "STAND-IN" not in log
    assert not instance.status.exists()
    assert daemon.exit_code() == 2
    env = instance.client_env()
    record_broker(env, holder_pid)
    done = subprocess.run(
        [sys.executable, "-I", "-c", CLIENT_CHECK.replace("SRC_PATH", SRC)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.stdout.splitlines() == [
        "get refused the answer did not come from the key broker (command)",
        "request refused the answer did not come from the key broker (command)",
    ]
    # The holder saw the request path's hello and nothing else of it.
    ids = record.read_text().split()
    assert str(mach.MSG_HELLO) in ids
    assert str(mach.MSG_REQUEST) not in ids
    stop.write_text("stop")
    print("squatter", mode, ids)


@pytest.mark.parametrize(
    ("hold_mode", "look_mode"), [("aqua", "background"), ("background", "aqua")]
)
def test_a_name_registered_in_one_session_is_found_from_the_other(
    short_dir: Path, scripts: List[Script], hold_mode: str, look_mode: str
) -> None:
    if "aqua" in (hold_mode, look_mode) and session_name() != "Aqua":
        pytest.skip("this process is not in the login session")
    name = "com.ildan.kstest.share." + uuid.uuid4().hex[:10]
    stop = short_dir / "stop"
    record = short_dir / "record"
    holder = Script(
        hold_mode, short_dir, "holder", python_argv(HOLD, name, str(stop), str(record))
    )
    scripts.append(holder)
    assert holder.wait_for("up")
    looker = Script(look_mode, short_dir, "looker", python_argv(LOOK, name))
    scripts.append(looker)
    assert looker.wait()
    report = json.loads(looker.output().strip().splitlines()[-1])
    print("cross-session", hold_mode, look_mode, report)
    assert report["look_up_kr"] == 0
    assert report["answered"] is True
    assert report["session"] == SESSIONS[look_mode]
    stop.write_text("stop")


def test_no_test_job_is_left_loaded() -> None:
    assert left_over_labels() == []
