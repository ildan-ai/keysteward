"""Tests 13, 14, 16, 17 for the ks-http-adapter."""

import ast
import json
import re
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from adapter_support import (
    ADAPTER_PATH,
    TOKEN,
    Running,
    env_for,
    load_adapter,
    write_standin,
)

ALLOW = ["/v1"]


def run_adapter(args, env, expect=None):
    return subprocess.run(
        [sys.executable, str(ADAPTER_PATH), *[str(a) for a in args]],
        env=env,
        capture_output=True,
        timeout=60,
    )


def child_guard(directory: Path) -> Path:
    """Child that records that it ran and dumps its environment."""
    script = (
        f"#!{sys.executable}\n"
        "import json, os\n"
        "guard = os.environ.get('CHILD_GUARD')\n"
        "if guard:\n"
        "    open(guard, 'w').write('ran')\n"
        "dump = os.environ.get('CHILD_DUMP')\n"
        "if dump:\n"
        "    open(dump, 'w').write(json.dumps(dict(os.environ)))\n"
    )
    path = directory / "child_probe.py"
    path.write_text(script)
    path.chmod(0o755)
    return path


# --- 13: logging leaks nothing and follows the fixed format ---


def test_log_format_and_no_leak(tmp_path, capfd, monkeypatch):
    monkeypatch.setenv("STANDIN_LOG", str(tmp_path / "standin.log"))
    client = write_standin(tmp_path)
    hdr_value = "canary-" + uuid.uuid4().hex
    body = ("payload-" + uuid.uuid4().hex).encode()
    query = "q=canary-" + uuid.uuid4().hex
    with Running(load_adapter(), ALLOW, str(client)) as server:
        server.request("GET", f"/v1?{query}")
        server.request("POST", "/v1", headers={"content-type": hdr_value}, body=body)
        server.request("OPTIONS", "/v1")  # 405, method "other"
        server.request("GET", "/nope/deep")  # 403
        server.request("GET", "/v1", token=TOKEN + "wrong", auth="x-api-key")  # 401
    captured = capfd.readouterr()
    text = captured.out + captured.err
    for needle in (TOKEN, TOKEN + "wrong", hdr_value, body.decode("latin-1"), query):
        assert needle not in text, f"leaked {needle[:8]}..."
    lines = [line for line in text.splitlines() if line.strip()]
    assert lines, "expected at least one log line (positive control)"
    for line in lines:
        assert re.fullmatch(r"ks-http-adapter: (GET|POST|other) \d{3}", line), line


# --- 14: no files written, and the source has no file-creating calls ---

FORBIDDEN_ATTRS = {
    "write_text",
    "write_bytes",
    "mkstemp",
    "mkdtemp",
    "NamedTemporaryFile",
    "TemporaryFile",
}


def forbidden_calls(source: str) -> list[str]:
    found = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id == "open":
            found.append("open")
        if isinstance(func, ast.Attribute) and func.attr in FORBIDDEN_ATTRS:
            found.append(func.attr)
    return found


def test_checker_self_test():
    assert forbidden_calls("x = open('p')\n") == ["open"]
    assert forbidden_calls("p.write_text('x')\n") == ["write_text"]
    assert forbidden_calls("x = len('p')\n") == []


def test_no_files_written(tmp_path, monkeypatch):
    work = tmp_path / "sandbox"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setenv("HOME", str(work))
    monkeypatch.setenv("TMPDIR", str(work))
    monkeypatch.setenv("STANDIN_LOG", str(tmp_path / "standin.log"))
    client = write_standin(tmp_path)
    with Running(load_adapter(), ALLOW, str(client)) as server:
        server.request("GET", "/v1")
        server.request("POST", "/v1", body=b"some-body")
    assert list(work.rglob("*")) == [], "adapter wrote files in a fresh directory"


def test_adapter_source_creates_no_files():
    assert forbidden_calls(ADAPTER_PATH.read_text()) == []


# --- 16: custom environment names for token and base URL ---


def test_custom_env_names(tmp_path):
    dump = tmp_path / "env.json"
    guard = tmp_path / "guard"
    client = write_standin(tmp_path)
    child = child_guard(tmp_path)
    env = env_for(
        tmp_path,
        STANDIN_LOG=str(tmp_path / "standin.log"),
        CHILD_DUMP=str(dump),
        CHILD_GUARD=str(guard),
    )
    proc = run_adapter(
        [
            "--client",
            client,
            "--service",
            "svc",
            "--allow-path",
            "/v1",
            "--token-env",
            "OPENAI_API_KEY",
            "--url-env",
            "OPENAI_BASE_URL",
            "--",
            child,
        ],
        env,
    )
    assert proc.returncode == 0, proc.stderr
    child_env = json.loads(dump.read_text())
    assert len(child_env["OPENAI_API_KEY"]) >= 32
    assert child_env["OPENAI_BASE_URL"].startswith("http://127.0.0.1:")
    assert "KS_ADAPTER_TOKEN" not in child_env
    assert "KS_ADAPTER_URL" not in child_env
    assert guard.exists()


# --- 17: usage errors exit 2 before anything starts or binds ---


def usage_cases(child):
    base = ["--allow-path", "/v1"]
    return [
        (base + ["--", child]),  # missing --service
        (["--service", "svc", "--", child]),  # missing --allow-path
        (["--service", "svc", "--allow-path", "/v1", "--host", "0.0.0.0", "--", child]),
        (
            [
                "--service",
                "svc",
                "--allow-path",
                "/v1",
                "--host",
                "localhost",
                "--",
                child,
            ]
        ),
        (
            [
                "--service",
                "svc",
                "--allow-path",
                "/v1",
                "--host",
                "example.com",
                "--",
                child,
            ]
        ),
        (["--service", "svc", "--allow-path", "/v1", child]),  # no --
        (["--service", "svc", "--allow-path", "/v1", "--"]),  # nothing after --
        (["--service", "svc", "--allow-path", "/v1", "--port", "abc", "--", child]),
        (["--service", "svc", "--allow-path", "/v1", "--port", "-1", "--", child]),
        (["--service", "svc", "--allow-path", "/v1", "--port", "70000", "--", child]),
    ]


@pytest.mark.parametrize("args", usage_cases("CHILD"))
def test_usage_errors_exit_2(tmp_path, args):
    guard = tmp_path / "guard"
    client = write_standin(tmp_path)
    child = child_guard(tmp_path)
    argv = [a if a != "CHILD" else str(child) for a in args]
    env = env_for(
        tmp_path, STANDIN_LOG=str(tmp_path / "standin.log"), CHILD_GUARD=str(guard)
    )
    proc = run_adapter(["--client", client, *argv], env)
    assert proc.returncode == 2, (proc.returncode, proc.stderr)
    assert len(proc.stderr.splitlines()) == 1, proc.stderr
    assert not guard.exists(), "child was started despite usage error"


def test_unstartable_command_exit_127(tmp_path):
    guard = tmp_path / "guard"
    client = write_standin(tmp_path)
    env = env_for(
        tmp_path, STANDIN_LOG=str(tmp_path / "standin.log"), CHILD_GUARD=str(guard)
    )
    proc = run_adapter(
        [
            "--client",
            client,
            "--service",
            "svc",
            "--allow-path",
            "/v1",
            "--",
            str(tmp_path / "definitely-not-here"),
        ],
        env,
    )
    assert proc.returncode == 127, proc.stderr
    assert not guard.exists()
