import hashlib
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

import pytest

PROGRAM = Path(__file__).resolve().parents[1] / "ks_exec.py"

VAR = "SECRET_VAL"
AMBIENT = "ambient-old-value"

STANDIN = """\
import json, os, signal, sys
with open(os.environ["STANDIN_LOG"], "ab") as f:
    f.write(json.dumps(sys.argv).encode() + b"\\n")
if os.environ.get("STANDIN_EXIT") == "SIGKILL":
    os.kill(os.getpid(), signal.SIGKILL)
code = int(os.environ.get("STANDIN_EXIT", "0"))
sys.stdout.buffer.write(open(os.environ["STANDIN_VALUE_FILE"], "rb").read())
sys.stdout.buffer.flush()
if code:
    print("stand-in failed", file=sys.stderr)
sys.exit(code)
"""

CHILD = (
    "import hashlib,os,sys;"
    "open(os.environ['CHILD_MARKER'],'w').close();"
    "print('argv',repr(sys.argv));"
    "v=os.environ[os.environ['CHILD_VAR']];"
    "print('match' if hashlib.sha256(v.encode()).hexdigest()==os.environ['CHILD_DIGEST'] else 'nomatch')"
)


def setup(tmp_path, value: bytes, exit_code: str = "0"):
    work = tmp_path / "work"
    work.mkdir()
    client = tmp_path / "standin.py"
    client.write_text(f"#!{sys.executable}\n{STANDIN}")
    client.chmod(0o755)
    value_file = tmp_path / "values" / "v"
    value_file.parent.mkdir()
    value_file.write_bytes(value)
    log = tmp_path / "log.jsonl"
    marker = work / "child-marker"
    env = {
        "PATH": os.environ.get("PATH", ""),
        "STANDIN_LOG": str(log),
        "STANDIN_VALUE_FILE": str(value_file),
        "STANDIN_EXIT": exit_code,
        "CHILD_MARKER": str(marker),
        "CHILD_DIGEST": hashlib.sha256(value).hexdigest(),
        "CHILD_VAR": VAR,
        VAR: AMBIENT,
        "HOME": str(work),
        "TMPDIR": str(work),
    }
    return {
        "work": work,
        "client": client,
        "log": log,
        "marker": marker,
        "env": env,
    }


def run(s, args):
    return subprocess.run(
        [sys.executable, str(PROGRAM), "--client", str(s["client"]), *args],
        capture_output=True,
        cwd=s["work"],
        env=s["env"],
        timeout=30,
    )


def success_args(extra=()):
    return ["--env", f"{VAR}=svc1", "--", sys.executable, "-c", CHILD, *extra]


def read_log(log: Path):
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_bytes().splitlines() if line.strip()]


def assert_no_leak(value: bytes, proc, s, child_out: bytes):
    assert value not in proc.stdout
    assert value not in proc.stderr
    assert value not in child_out
    if s["log"].exists():
        assert value not in s["log"].read_bytes()
    for f in s["work"].rglob("*"):
        if f.is_file():
            assert value not in f.read_bytes(), f


def test_value_reaches_child_env_only(tmp_path):
    value = secrets.token_urlsafe(32).encode()
    s = setup(tmp_path, value)
    p = run(s, success_args())
    assert p.returncode == 0, (p.stdout, p.stderr)
    assert b"match" in p.stdout
    assert b"nomatch" not in p.stdout
    assert s["marker"].exists()  # positive control: the child does run
    assert AMBIENT.encode() not in p.stdout  # ambient value was overwritten
    assert_no_leak(value, p, s, p.stdout)


def test_standin_called_exactly_once_per_env_in_order(tmp_path):
    s = setup(tmp_path, b"v1")
    args = [
        "--env",
        f"{VAR}=svc1",
        "--env",
        f"{VAR}_2=svc2",
        "--",
        sys.executable,
        "-c",
        CHILD,
    ]
    p = run(s, args)
    assert p.returncode == 0, (p.stdout, p.stderr)
    assert read_log(s["log"]) == [
        [str(s["client"]), "get", "svc1"],
        [str(s["client"]), "get", "svc2"],
    ]


@pytest.mark.parametrize("code", [10, 11, 12, 13, 14, 15])
def test_client_failure_fails_closed(tmp_path, code):
    value = secrets.token_urlsafe(32).encode()
    s = setup(tmp_path, value, exit_code=str(code))
    p = run(s, success_args())
    assert p.returncode == code
    assert not s["marker"].exists()
    assert value not in p.stdout and value not in p.stderr


@pytest.mark.parametrize(
    "value",
    [b"", b"\xff\xfe", b"a\x00b", b"x" * 65537],
    ids=["empty", "bad-utf8", "nul", "too-long"],
)
def test_bad_value_fails_closed(tmp_path, value):
    s = setup(tmp_path, value)
    p = run(s, success_args())
    assert p.returncode == 1, (p.stdout, p.stderr)
    assert not s["marker"].exists()
    # An empty value is a substring of anything, so it has nothing to leak.
    assert not value or (value not in p.stdout and value not in p.stderr)


def test_max_size_value_works(tmp_path):
    value = b"x" * 65536
    s = setup(tmp_path, value)
    p = run(s, success_args())
    assert p.returncode == 0, (p.stdout, p.stderr)
    assert b"match" in p.stdout


def test_trailing_newline_preserved(tmp_path):
    value = b"abc\n"
    s = setup(tmp_path, value)
    p = run(s, success_args())
    assert p.returncode == 0, (p.stdout, p.stderr)
    assert b"match" in p.stdout


BAD_ENVVARS = ["1A", "A-B", ""]
BAD_SERVICES = ["-x", "", "a b"]


def usage_cases(cmd):
    return [
        ["--env", f"{VAR}=svc1"],  # no --
        ["--env", f"{VAR}=svc1", "--"],  # nothing after --
        ["--", *cmd],  # no --env
        ["--env", VAR, "--", *cmd],  # no =
        *[["--env", f"{name}=svc1", "--", *cmd] for name in BAD_ENVVARS],
        *[["--env", f"{VAR}={svc}", "--", *cmd] for svc in BAD_SERVICES],
        ["--env", f"{VAR}=svc1", "--env", f"{VAR}=svc2", "--", *cmd],  # repeated
    ]


@pytest.mark.parametrize(
    "args", usage_cases([sys.executable, "-c", CHILD]), ids=lambda a: " ".join(a)
)
def test_usage_errors_never_run_client_or_child(tmp_path, args):
    value = secrets.token_urlsafe(32).encode()
    s = setup(tmp_path, value)
    p = run(s, args)
    assert p.returncode == 2, (p.stdout, p.stderr)
    assert not s["marker"].exists()
    assert read_log(s["log"]) == []


def test_missing_client(tmp_path):
    value = secrets.token_urlsafe(32).encode()
    s = setup(tmp_path, value)
    s["client"] = tmp_path / "no-such-client"
    p = run(s, success_args())
    assert p.returncode == 127
    assert not s["marker"].exists()


def test_missing_command(tmp_path):
    value = secrets.token_urlsafe(32).encode()
    s = setup(tmp_path, value)
    p = run(s, ["--env", f"{VAR}=svc1", "--", "no-such-command-xyz"])
    assert p.returncode == 127
    assert value not in p.stdout and value not in p.stderr


def test_args_after_ddash_pass_through(tmp_path):
    value = secrets.token_urlsafe(32).encode()
    s = setup(tmp_path, value)
    p = run(s, success_args(["--env", "-x", "--"]))
    assert p.returncode == 0, (p.stdout, p.stderr)
    assert b"'--env'" in p.stdout
    assert b"'-x'" in p.stdout
    assert b"'--'" in p.stdout
    assert value not in p.stdout


def test_client_killed_by_signal(tmp_path):
    value = secrets.token_urlsafe(32).encode()
    s = setup(tmp_path, value, exit_code="SIGKILL")
    p = run(s, success_args())
    assert p.returncode == 1
    assert not s["marker"].exists()


def test_the_command_may_not_dump_core(tmp_path):
    s = setup(tmp_path, b"v1")
    code = "import resource; print(resource.getrlimit(resource.RLIMIT_CORE))"
    p = run(s, ["--env", f"{VAR}=svc1", "--", sys.executable, "-c", code])
    assert p.returncode == 0, (p.stdout, p.stderr)
    assert p.stdout.strip() == b"(0, 0)"
