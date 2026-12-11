"""The pinned answer and client lines hold over the macOS request path.

The golden contract is written against the socket transport; the same
request line, the same answer bodies and the same client stderr lines
must come out of the Mach service, judged by the audit token.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional

import pytest

from keysteward import mach
from keysteward import ratelimit as kratelimit
from mach_support import (
    FakeAnswerService,
    RawClient,
    permissive_client_argv,
)
from old_names import OLD_VARIABLE_PREFIX
from test_broker import SENTINEL
from test_unix_proxy import ToolVerifier

mac_only = pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")

pytestmark = [mac_only]

GOLDEN = json.loads((Path(__file__).parent / "golden" / "contract.json").read_text())
SERVICE = "ALPHA_API_KEY"
BOTH = ("ALPHA_API_KEY", "BRAVO_API_KEY")
REFUSED_CODES = (
    "not-loaded",
    "expired",
    "unknown-service",
    "peer-refused",
    "rate-limited",
    "malformed",
)

REQUESTS = {
    "unknown-service": b'{"v": 1, "service": "NOPE"}\n',
    "malformed": b"x" * 600 + b"\n",
}


@pytest.fixture
def instance(short_dir, monkeypatch):
    path = str(short_dir / "x" / "b.sock")
    monkeypatch.setenv("KEYSTEWARD_SOCKET", path)
    return path


def build_setup(code: str, mach_setup: Any, instance: str) -> Any:
    """The served service one answer code needs, as the socket rig builds it."""
    if code == "not-loaded":
        setup = mach_setup(
            path=instance,
            services=BOTH,
            get_services=BOTH,
            scopes={"tool": BOTH},
        )
        setup.table.wipe()
        return setup
    if code == "peer-refused":
        return mach_setup(
            path=instance,
            services=BOTH,
            get_services=BOTH,
            scopes={"tool": BOTH},
            verifier=ToolVerifier(allow=False),
        )
    if code == "rate-limited":
        return mach_setup(
            path=instance,
            services=BOTH,
            get_services=BOTH,
            scopes={"tool": BOTH},
            limiter=kratelimit.RateLimiter(total=0),
        )
    if code == "expired":
        return mach_setup(
            path=instance,
            services=BOTH,
            get_services=BOTH,
            scopes={"tool": BOTH},
            max_seconds=1.0,
            elapsed=lambda: 5.0,
        )
    return mach_setup(
        path=instance, services=BOTH, get_services=BOTH, scopes={"tool": BOTH}
    )


def exchange(setup: Any, request: bytes) -> Optional[bytes]:
    """One get over the service; the body of the answer, or None."""
    client = RawClient(setup)
    try:
        reply_port = client.send(mach.MSG_GET, request)
        got = client.answer(reply_port) if reply_port else None
    finally:
        client.close()
    if got is None:
        return None
    try:
        return got.body()
    finally:
        got.destroy()


@pytest.mark.parametrize("code", sorted(GOLDEN["answers"]))
def test_each_answer_line_over_the_service_is_pinned_byte_for_byte(
    mach_setup, instance, code
):
    setup = build_setup(code, mach_setup, instance)
    try:
        request = REQUESTS.get(code, GOLDEN["request_line"].encode())
        body = exchange(setup, request)
    finally:
        setup.stop()
    assert body == GOLDEN["answers"][code].encode()


def run_client(
    service: str, socket_path: str, extra: Any
) -> subprocess.CompletedProcess:
    env = (
        {k: v for k, v in os.environ.items() if not k.startswith(OLD_VARIABLE_PREFIX)}
        | {"KEYSTEWARD_SOCKET": socket_path}
        | extra
    )
    return subprocess.run(
        permissive_client_argv(service),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        check=False,
        timeout=60,
    )


@pytest.mark.parametrize("code", REFUSED_CODES)
def test_each_client_line_over_the_service_is_pinned(instance, code):
    kernel = mach.Mach()
    fake = FakeAnswerService(
        kernel, mach.service_name(instance), GOLDEN["answers"][code].encode()
    )
    try:
        result = run_client("ALPHA_API_KEY", instance, {})
    finally:
        fake.stop()
    assert (
        result.returncode
        == GOLDEN["client_exit_codes"][
            "no-key" if code in ("not-loaded", "expired") else "refused"
        ]
    )
    assert result.stderr.decode() == GOLDEN["client_lines"][code] + "\n"


def test_an_unreadable_answer_over_the_service_is_pinned(instance):
    kernel = mach.Mach()
    fake = FakeAnswerService(kernel, mach.service_name(instance), b"not json\n")
    try:
        result = run_client("ALPHA_API_KEY", instance, {})
    finally:
        fake.stop()
    assert result.stderr.decode() == GOLDEN["client_lines"]["unreadable"] + "\n"


def test_an_answer_with_an_unknown_code_never_shows_its_code(instance):
    kernel = mach.Mach()
    fake = FakeAnswerService(
        kernel,
        mach.service_name(instance),
        f'{{"ok": false, "code": "{SENTINEL}"}}\n'.encode(),
    )
    try:
        result = run_client("ALPHA_API_KEY", instance, {})
    finally:
        fake.stop()
    stderr = result.stderr.decode()
    assert stderr == GOLDEN["client_lines"]["unreadable"] + "\n"
    assert SENTINEL not in stderr


def test_with_no_service_the_client_names_the_session(instance):
    result = run_client("ALPHA_API_KEY", instance, {})
    stderr = result.stderr.decode()
    lines = stderr.split("\n")
    assert result.returncode == GOLDEN["client_exit_codes"]["no-broker"]
    assert result.stdout == b""
    assert lines[0] == GOLDEN["client_lines"]["no-broker"]
    assert lines[1].startswith("session: ")
    assert lines[1][len("session: ") :]
    assert len(lines) == 3 and lines[2] == ""


def test_a_real_service_prints_the_value_with_no_newline(mach_setup, instance):
    setup = mach_setup(
        path=instance,
        services=("ALPHA_API_KEY",),
        get_services=("ALPHA_API_KEY",),
        scopes={"tool": ("ALPHA_API_KEY",)},
    )
    try:
        result = run_client("ALPHA_API_KEY", instance, {"CLAUDECODE": "1"})
    finally:
        setup.stop()
    assert result.returncode == 0
    assert result.stdout == f"{SENTINEL}-{SERVICE}".encode()
