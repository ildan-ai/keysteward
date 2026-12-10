"""The real daemon process serves a proxy service to a sanctioned program.
A stand-in value is searched for in every output of every layer: each client
step, the daemon log and stderr, and the status file. The proxy host is
`.invalid` and never resolves, so no request leaves the machine."""

import base64
import subprocess
import sys
import time
from pathlib import Path

import pytest

from mach_support import record_broker
from test_broker import (
    BROKER_ARGV,
    SENTINEL,
    needs_a_served_platform,
    start_env,
    write_config,
    write_tool,
)

pytestmark = [
    pytest.mark.skipif(sys.platform == "win32", reason="no Unix socket on Windows"),
    needs_a_served_platform,
]

SRC = str(Path(__file__).resolve().parent.parent / "src")
LABELS = ("request-proxy", "request-get", "mode-proxy", "get-proxy", "get-get")

TOOL_BODY = (
    "import io, sys\n"
    f"sys.path.insert(0, {SRC!r})\n"
    "import keysteward.client_request as cr\n"
    "import keysteward.client as kc\n"
    "\n"
    "class Out(io.StringIO):\n"
    "    def __init__(self):\n"
    "        super().__init__()\n"
    "        self.buffer = io.BytesIO()\n"
    "\n"
    "def step(label, call):\n"
    "    out, err = Out(), Out()\n"
    "    saved = sys.stdout, sys.stderr\n"
    "    sys.stdout, sys.stderr = out, err\n"
    "    try:\n"
    "        code = call()\n"
    "    finally:\n"
    "        sys.stdout, sys.stderr = saved\n"
    '    print(f"{label} {code}")\n'
    "    print(out.getvalue() + out.buffer.getvalue()"
    '.decode("utf-8", "replace") + err.getvalue(), end="")\n'
    "\n"
    'step("request-proxy", lambda: cr.main(["ALPHA_API_KEY", "GET", "/v1/x"]))\n'
    'step("request-get", lambda: cr.main(["GAMMA_API_KEY", "GET", "/v1/x"]))\n'
    'step("mode-proxy", lambda: cr.main(["--mode", "ALPHA_API_KEY"]))\n'
    'step("get-proxy", lambda: kc.main(["ALPHA_API_KEY"]))\n'
    'step("get-get", lambda: kc.main(["GAMMA_API_KEY"]))\n'
)


def parse_steps(text: str) -> dict:
    """`<label> <exit code>` lines with everything a step printed after it."""
    steps, label = {}, None
    for line in text.splitlines():
        head = line.split(" ", 1)
        if head[0] in LABELS and len(head) == 2 and head[1].isdigit():
            label, steps[label] = head[0], (head[1], "")
        elif label is not None:
            steps[label] = (steps[label][0], steps[label][1] + line + "\n")
    return steps


def test_the_real_daemon_serves_a_proxy_service_to_a_sanctioned_program(short_dir):
    env = start_env(short_dir, KEY_BROKER_STAND_IN_VALUE=SENTINEL)
    config = write_config(
        short_dir,
        services=["ALPHA_API_KEY", "GAMMA_API_KEY"],
        get_services=["GAMMA_API_KEY"],
        proxy={
            "ALPHA_API_KEY": {
                "host": "api.example.invalid",
                "header": "Authorization",
                "value_format": "Bearer {key}",
            }
        },
        # A program lists proxy services or hand-out services, never both, so
        # the running tool holds the proxy service and a second program the key.
        sanctioned={
            "my-llm-cli": {
                "path": str(short_dir / "my-llm-cli"),
                "services": ["ALPHA_API_KEY"],
            },
            "my-launcher": {
                "path": str(write_tool(short_dir, "my-launcher")),
                "services": ["GAMMA_API_KEY"],
            },
        },
        **({"interpreters": [sys.executable]} if sys.platform == "darwin" else {}),
    )
    # write_config stubs the tool; the sanctioned program is written over it.
    # The peer check refuses a python process with PYTHONPATH, and -I ignores it.
    tool = short_dir / "my-llm-cli"
    tool.write_text(f"#!{sys.executable} -I\n" + TOOL_BODY)
    tool.chmod(0o755)
    env["KEY_BROKER_CONFIG"] = str(config)
    env.pop("PYTHONPATH", None)
    daemon = subprocess.Popen(
        # The argument vector start gives the daemon; the config rides in KEY_BROKER_CONFIG.
        BROKER_ARGV,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        status = Path(env["KEY_BROKER_STATUS"])
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline and not status.exists():
            time.sleep(0.1)
        assert status.exists(), "the daemon never wrote its status file"
        if sys.platform == "darwin":
            record_broker(env, daemon.pid)
        status_text = status.read_text()
        done = subprocess.run(
            [str(tool)],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
        )
    finally:
        daemon.terminate()
        out, err = daemon.communicate(timeout=15)
    stderr = err.decode("utf-8", "replace")
    steps = parse_steps(done.stdout)
    assert set(steps) == set(LABELS), done.stdout
    if sys.platform == "darwin":
        code, text = steps["request-proxy"]
        assert code == "11"
        assert text.strip() == "key broker refused the request (upstream-unreachable)"
        # The running tool lists the proxy service only, so a hand-out service
        # is outside its scope and the broker refuses it as the scope refusal.
        code, text = steps["request-get"]
        assert code == "11" and "peer-refused" in text
        assert "proxy" in steps["mode-proxy"][1]
        code, text = steps["get-proxy"]
        assert code == "11" and "proxy-only" in text
        # The running tool lists the proxy service only, so the key is outside its
        # scope; the hand-out program that lists it is the other entry.
        code, text = steps["get-get"]
        assert code == "11" and "peer-refused" in text
        assert f"{SENTINEL}-GAMMA_API_KEY" not in text
    else:
        for label, expected in (
            ("request-proxy", "11"),
            ("request-get", "11"),
            ("get-proxy", "11"),
        ):
            code, text = steps[label]
            assert code == expected and "peer-refused" in text
    hidden = f"{SENTINEL}-ALPHA_API_KEY".encode()
    for form in (hidden, base64.b64encode(hidden), hidden.hex().encode()):
        assert form not in (done.stdout + done.stderr + stderr + status_text).encode()
    if sys.platform in ("darwin", "linux"):
        assert "proxy serving ALPHA_API_KEY" in stderr
    assert "Traceback" not in stderr
