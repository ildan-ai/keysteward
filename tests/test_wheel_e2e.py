"""From the installed wheel alone: help for every script, and a stand-in run end to end."""

import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict

import pytest

from test_broker import SENTINEL, needs_a_served_platform, start_env, write_config
from test_packaging import STABLE

if sys.platform != "win32":
    from ptyrun import run_in_terminal


@pytest.mark.parametrize("name", list(STABLE))
@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_every_console_script_answers_help_with_a_usage_line(installed, name, flag):
    done = subprocess.run(
        [str(installed / "bin" / name), flag], capture_output=True, text=True
    )
    assert done.returncode == 0
    assert done.stdout.startswith("usage: ")
    if name == "key-broker-request":
        assert done.stdout.startswith("usage: key-broker-request")
    assert done.stderr == ""


def sanctioned_client(short_dir: Path, installed: Path) -> Path:
    """A program on the list that asks for a value through the installed client."""
    tool = short_dir / "my-llm-cli"
    tool.write_text(
        f"#!{sys.executable} -I\n"
        "import subprocess, sys\n"
        f"done = subprocess.run([{str(installed / 'bin' / 'key-broker-get')!r}, 'ALPHA_API_KEY'],"
        " capture_output=True, text=True)\n"
        "print(done.returncode)\n"
        "print(done.stdout)\n"
        "print(done.stderr)\n"
    )
    tool.chmod(0o755)
    return tool


def env_for(short_dir: Path, installed: Path) -> Dict[str, str]:
    env = start_env(short_dir, KEYSTEWARD_STAND_IN_VALUE=SENTINEL)
    if sys.platform == "darwin":
        # The test interpreter may be a venv, which the broker takes only when listed.
        config = write_config(short_dir, interpreters=[sys.executable])
        env["KEY_BROKER_CONFIG"] = str(config)
    env["PATH"] = f"{installed / 'bin'}{os.pathsep}{env['PATH']}"
    return env


@needs_a_served_platform
def test_the_installed_wheel_starts_serves_a_listed_program_and_stops(
    short_dir,
    installed,
):
    env = env_for(short_dir, installed)
    tool = sanctioned_client(short_dir, installed)
    try:
        started = run_in_terminal(
            [str(installed / "bin" / "key-broker-start")],
            capture_output=True,
            env=env,
            timeout=60,
        )
        assert started.returncode == 0, started.stderr
        asked = subprocess.run(
            [str(tool)], capture_output=True, text=True, env=env, timeout=60
        )
        code, _, rest = asked.stdout.partition("\n")
        if sys.platform == "darwin":
            assert code == "0"
            assert rest.startswith(f"{SENTINEL}-ALPHA_API_KEY")
        else:
            # An operating system whose peer check is not measured serves nobody.
            assert code == "11"
            assert "peer-refused" in rest
        # Anything that is not the listed program is refused on every platform.
        direct = subprocess.run(
            [str(installed / "bin" / "key-broker-get"), "ALPHA_API_KEY"],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        assert direct.returncode == 11
        assert "peer-refused" in direct.stderr
        assert SENTINEL not in direct.stderr
    finally:
        stopped = run_in_terminal(
            [str(installed / "bin" / "key-broker-stop")],
            capture_output=True,
            env=env,
            timeout=60,
        )
    assert stopped.returncode == 0
    deadline = time.monotonic() + 10
    while (Path(env["KEY_BROKER_STATUS"])).exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    assert not Path(env["KEY_BROKER_STATUS"]).exists()
