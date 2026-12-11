"""The fresh-environment wheel check: it passes the real wheel and fails a wrong one."""

import importlib.util
import stat
import sys
from pathlib import Path
from typing import Dict, Optional

import pytest

from test_broker import REPO

spec = importlib.util.spec_from_file_location(
    "check_fresh_wheel", REPO / "tools" / "check_fresh_wheel.py"
)
assert spec is not None and spec.loader is not None
tool = importlib.util.module_from_spec(spec)
sys.modules["check_fresh_wheel"] = tool
spec.loader.exec_module(tool)

PROXY_ONLY = tool.PROXY_ONLY
INSTALL_REFUSED = "keysteward: service install refused: Windows serves nobody until"
GET_USAGE = "usage: keysteward get <SERVICE>"
POSIX_SERVICE = "keysteward: service is available on Windows only"


@pytest.fixture(autouse=True)
def no_service_installed(monkeypatch):
    monkeypatch.setattr(tool, "service_state", lambda: tool.SERVICE_NOT_INSTALLED)


def script(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def fake_venv(
    root: Path, windows: bool, overrides: Optional[Dict[str, str]] = None
) -> Path:
    """A folder of stand-in programs that behave as the shipped wheel does."""
    scripts = tool.bin_dir(root, windows)
    suffix = ".exe" if windows else ""
    script(
        scripts / f"python{suffix}", 'echo "/venv/lib/site-packages/keysteward/x.py"\n'
    )
    usage = {"keysteward": "usage: keysteward {start|stop|status|get <SERVICE>}"}
    for name in tool.SCRIPTS:
        text = usage.get(name, f"usage: {name}")
        body = f'case "$1" in\n  --help) echo "{text}"; exit 0;;\nesac\n'
        if name == "keysteward":
            lone = ' || [ "$1" = service -a $# -eq 1 ]' if windows else ""
            body += f"if [ $# -eq 0 ]{lone}; then\n"
            body += f'  echo "{text}" >&2; exit 2\nfi\n'
            body += f'if [ "$1" = get -a $# -eq 1 ]; then echo "{GET_USAGE}" >&2; exit 2; fi\n'
            if windows:
                body += (
                    f'if [ "$1" = get ]; then echo "{PROXY_ONLY}" >&2; exit 15; fi\n'
                )
                body += f'echo "{INSTALL_REFUSED} measured" >&2; exit 1\n'
            else:
                body += f'if [ "$1" = service ]; then echo "{POSIX_SERVICE}" >&2; exit 2; fi\n'
                body += f'case "$1" in -*) echo "{text}" >&2; exit 2;; esac\n'
        body += "exit 0\n"
        script(scripts / f"{name}{suffix}", (overrides or {}).get(name, body))
    return root


@pytest.mark.parametrize("windows", [False, True])
def test_stand_ins_that_refuse_as_written_pass(tmp_path, windows):
    venv = fake_venv(tmp_path, windows)
    assert tool.check(venv, windows) == []
    assert tool.run(["--venv", str(venv)], windows=windows) == 0


@pytest.mark.parametrize("verb", ["install", "uninstall"])
def test_posix_service_verb_that_succeeds_fails_the_check(tmp_path, verb):
    body = f'if [ "$2" = {verb} ]; then echo done; exit 0; fi\n'
    body += 'case "$1" in --help) echo "usage: keysteward"; exit 0;; esac\n'
    body += 'echo "usage: keysteward" >&2; exit 2\n'
    venv = fake_venv(tmp_path, False, {"keysteward": body})
    failures = tool.check(venv, False)
    assert f"keysteward service {verb}: exit 0, wanted 2" in failures


def test_posix_option_before_the_verb_that_runs_it_fails_the_check(tmp_path):
    body = 'case "$1" in --help) echo "usage: keysteward"; exit 0;; esac\n'
    body += f'if [ "$1" = service ]; then echo "{POSIX_SERVICE}" >&2; exit 2; fi\n'
    body += 'if [ $# -eq 0 ]; then echo "usage: keysteward" >&2; exit 2; fi\n'
    body += "exit 0\n"
    venv = fake_venv(tmp_path, False, {"keysteward": body})
    failures = tool.check(venv, False)
    assert any(line.startswith("keysteward --opt status: exit 0") for line in failures)


def test_windows_service_install_that_succeeds_fails_the_check(tmp_path):
    venv = fake_venv(tmp_path, True, {"keysteward": "echo installed\nexit 0\n"})
    failures = tool.check(venv, True)
    assert any(
        "service install" in line and "exit 0, wanted 1" in line for line in failures
    )
    assert tool.run(["--venv", str(venv)], windows=True) == 1


def test_windows_get_that_prints_a_key_fails_the_check(tmp_path):
    body = 'case "$1" in --help) echo "usage: keysteward"; exit 0;; esac\n'
    body += 'if [ $# -eq 0 ]; then echo "usage: keysteward" >&2; exit 2; fi\n'
    body += f'if [ "$1" = get -a $# -eq 1 ]; then echo "{GET_USAGE}" >&2; exit 2; fi\n'
    body += 'if [ "$1" = get ]; then echo a-key-value; exit 0; fi\n'
    body += f'echo "{INSTALL_REFUSED} measured" >&2; exit 1\n'
    venv = fake_venv(tmp_path, True, {"keysteward": body})
    failures = tool.check(venv, True)
    assert any(
        line.startswith("keysteward get ALPHA_API_KEY: exit 0") for line in failures
    )


def test_a_refusal_with_the_wrong_words_fails_the_check(tmp_path):
    body = 'case "$1" in --help) echo "usage: keysteward"; exit 0;; esac\n'
    body += 'echo "nope" >&2; exit 1\n'
    venv = fake_venv(tmp_path, True, {"keysteward": body})
    failures = tool.check(venv, True)
    assert any("stderr lacks" in line or "wanted 2" in line for line in failures)


def test_a_package_taken_from_a_checkout_fails_the_check(tmp_path):
    venv = fake_venv(tmp_path, False)
    script(tool.bin_dir(venv, False) / "python", 'echo "/work/src/keysteward/x.py"\n')
    failures = tool.check(venv, False)
    assert any("not imported from site-packages" in line for line in failures)


def test_a_missing_script_fails_the_check(tmp_path):
    venv = fake_venv(tmp_path, False)
    (tool.bin_dir(venv, False) / "keysteward").unlink()
    failures = tool.check(venv, False)
    assert any("keysteward: not installed" in line for line in failures)


def test_the_check_expects_the_one_script_and_no_other():
    assert tool.SCRIPTS == ("keysteward",)


def test_a_missing_environment_is_bad_usage(tmp_path):
    assert tool.run(["--venv", str(tmp_path / "none")], windows=False) == 2


def test_the_real_wheel_passes_on_this_platform(installed):
    assert tool.check(installed, False) == []


def test_the_expected_windows_get_refusal_is_the_text_the_package_ships():
    from keysteward.client import PROXY_ONLY as shipped

    assert tool.PROXY_ONLY == shipped


def test_the_expected_windows_get_status_is_the_one_the_package_exits_with():
    from keysteward.errors import Unavailable

    statuses = {case[1] for _, case in tool.windows_cases() if case[2] == PROXY_ONLY}
    assert statuses == {Unavailable.exit_code}


def test_windows_get_that_adds_text_to_the_refusal_fails_the_check(tmp_path):
    body = 'case "$1" in --help) echo "usage: keysteward"; exit 0;; esac\n'
    body += 'if [ $# -eq 0 ]; then echo "usage: keysteward" >&2; exit 2; fi\n'
    body += f'if [ "$1" = get -a $# -eq 1 ]; then echo "{GET_USAGE}" >&2; exit 2; fi\n'
    body += f'if [ "$1" = get ]; then echo "{PROXY_ONLY} sk-leaked-value" >&2; exit 15; fi\n'
    body += f'echo "{INSTALL_REFUSED} measured" >&2; exit 1\n'
    venv = fake_venv(tmp_path, True, {"keysteward": body})
    failures = tool.check(venv, True)
    assert any("is not exactly" in line for line in failures)


def test_a_service_left_installed_fails_the_check_even_when_the_words_are_right(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(tool, "service_state", lambda: 0)
    venv = fake_venv(tmp_path, True)
    failures = tool.check(venv, True)
    assert any("service exists after the refused install" in line for line in failures)
