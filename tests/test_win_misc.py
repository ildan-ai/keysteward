"""The Windows layer's edges that need no Windows: hardening, the guards, the release check."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from keysteward import config as cfg
from keysteward import winapi
from keysteward.errors import BrokerError
from keysteward.harden import harden_windows
from keysteward.runners import make_op_checker
from keysteward.winapi import SID_SYSTEM, service_sid
from winfakes import FakeWin32

ROOT = Path(__file__).resolve().parent.parent


def test_hardening_names_only_the_service_and_the_system():
    win = FakeWin32()
    harden_windows(win, service_sid())
    assert win.hardened == [(service_sid(), SID_SYSTEM)]


def test_a_failed_hardening_call_stops_the_service_with_the_reason():
    win = FakeWin32()
    win.harden_error = OSError(5, "Access is denied")
    with pytest.raises(BrokerError, match="cannot harden the service process"):
        harden_windows(win, service_sid())


def test_the_real_seam_refuses_to_load_off_windows():
    if sys.platform == "win32":
        pytest.skip("this is Windows")
    with pytest.raises(BrokerError, match="runs only on Windows"):
        winapi.real_win32()
    with pytest.raises(BrokerError, match="runs only on Windows"):
        make_op_checker("", "win32")


def test_the_ctypes_layer_imports_off_windows_without_touching_the_system():
    import importlib

    module = importlib.import_module("keysteward.winapi_ctypes")
    assert hasattr(module, "RealWin32")
    if sys.platform != "win32":
        with pytest.raises(AttributeError):
            module.libs()


def test_the_ctypes_layer_answers_every_call_the_seam_names():
    import importlib

    module = importlib.import_module("keysteward.winapi_ctypes")
    wanted = {
        name
        for name, value in vars(winapi.Win32).items()
        if callable(value) and not name.startswith("_")
    }
    missing = sorted(name for name in wanted if not hasattr(module.RealWin32, name))
    assert missing == []


def test_the_seam_and_the_fake_have_the_same_calls():
    wanted = {
        name
        for name, value in vars(winapi.Win32).items()
        if callable(value) and not name.startswith("_")
    }
    assert sorted(name for name in wanted if not hasattr(FakeWin32, name)) == []


def release_check(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-I", str(ROOT / "tools" / "check_pin_evidence.py"), *args],
        capture_output=True,
        text=True,
        check=False,
        env={"PYTHONPATH": str(ROOT / "src")},
    )


def test_the_release_check_passes_on_the_shipped_pin_and_its_evidence():
    required = release_check("--require-pin")
    assert required.returncode == 0, required.stderr
    assert "1 pin(s), 0 finding(s)" in required.stdout


def test_the_release_check_fails_when_the_evidence_loses_a_source(tmp_path):
    evidence = json.loads((ROOT / "docs" / "op-signer-pin-evidence.json").read_text())
    evidence["pins"][0]["sources"].pop()
    path = tmp_path / "evidence.json"
    path.write_text(json.dumps(evidence))
    result = release_check("--evidence", str(path), "--require-pin")
    assert result.returncode == 1
    assert "1 agreeing source" in result.stderr


def test_the_release_check_refuses_evidence_for_a_pin_with_one_source(
    tmp_path, monkeypatch
):
    from keysteward.runners import pins

    oid = "1.3.6.1.4.1.311.97.456.789"
    root = "ab" * 32
    one = {"pins": [{"identity_eku": oid, "root_key_sha256": root,
                     "subject": pins.OP_SIGNER_SUBJECT,
                     "sources": [{"kind": "installed-binary", "identity_eku": oid,
                                  "root_key_sha256": root}]}]}  # fmt: skip
    assert any(
        "1 agreeing source" in p
        for p in pins.check_evidence(one, frozenset({(oid, root)}))
    )


def test_check_evidence_refuses_two_invented_source_kinds():
    from keysteward.runners import pins

    oid = "1.3.6.1.4.1.311.97.456.789"
    root = "ab" * 32
    evidence = {"pins": [{"identity_eku": oid, "root_key_sha256": root,
                          "subject": pins.OP_SIGNER_SUBJECT,
                          "sources": [{"kind": "alpha-source", "identity_eku": oid,
                                       "root_key_sha256": root},
                                      {"kind": "beta-source", "identity_eku": oid,
                                       "root_key_sha256": root}]}]}  # fmt: skip
    assert pins.check_evidence(evidence, frozenset({(oid, root)})) != []


def test_check_evidence_refuses_one_invented_source_kind():
    from keysteward.runners import pins

    oid = "1.3.6.1.4.1.311.97.456.789"
    root = "ab" * 32
    evidence = {"pins": [{"identity_eku": oid, "root_key_sha256": root,
                          "subject": pins.OP_SIGNER_SUBJECT,
                          "sources": [{"kind": "installed-binary", "identity_eku": oid,
                                       "root_key_sha256": root},
                                      {"kind": "made-up", "identity_eku": oid,
                                       "root_key_sha256": root}]}]}  # fmt: skip
    assert pins.check_evidence(evidence, frozenset({(oid, root)})) != []


def test_check_evidence_accepts_the_two_documented_source_kinds():
    from keysteward.runners import pins

    oid = "1.3.6.1.4.1.311.97.456.789"
    root = "ab" * 32
    evidence = {"pins": [{"identity_eku": oid, "root_key_sha256": root,
                          "subject": pins.OP_SIGNER_SUBJECT,
                          "sources": [{"kind": "installed-binary", "identity_eku": oid,
                                       "root_key_sha256": root},
                                      {"kind": "vendor-installer", "identity_eku": oid,
                                       "root_key_sha256": root}]}]}  # fmt: skip
    assert pins.check_evidence(evidence, frozenset({(oid, root)})) == []


def test_check_evidence_refuses_a_source_carrying_a_different_identity():
    from keysteward.runners import pins

    oid = "1.3.6.1.4.1.311.97.456.789"
    root = "ab" * 32
    evidence = {"pins": [{"identity_eku": oid, "root_key_sha256": root,
                          "subject": pins.OP_SIGNER_SUBJECT,
                          "sources": [{"kind": "installed-binary", "identity_eku": oid,
                                       "root_key_sha256": root},
                                      {"kind": "vendor-installer",
                                       "identity_eku": "1.3.6.1.4.1.311.97.999.888",
                                       "root_key_sha256": root}]}]}  # fmt: skip
    problems = pins.check_evidence(evidence, frozenset({(oid, root)}))
    assert problems
    assert any("another identity" in p for p in problems)


def test_check_evidence_accepts_different_leaf_keys_with_same_oid_and_root():
    """Two certificates with different leaf keys but the same identity pass."""
    from keysteward.runners import pins

    oid = "1.3.6.1.4.1.311.97.456.789"
    root = "ab" * 32
    evidence = {"pins": [{"identity_eku": oid, "root_key_sha256": root,
                          "subject": pins.OP_SIGNER_SUBJECT,
                          "sources": [{"kind": "installed-binary", "identity_eku": oid,
                                       "root_key_sha256": root,
                                       "signer_key_sha256": "cd" * 32},
                                      {"kind": "vendor-installer", "identity_eku": oid,
                                       "root_key_sha256": root,
                                       "signer_key_sha256": "ef" * 32}]}]}  # fmt: skip
    assert pins.check_evidence(evidence, frozenset({(oid, root)})) == []


def test_check_evidence_refuses_an_oid_outside_the_identity_arc():
    from keysteward.runners import pins

    root = "ab" * 32
    problems = pins.check_evidence({}, frozenset({("1.3.6.1.5.5.7.3.3", root)}))
    assert any("not a Microsoft identity OID" in p for p in problems)


def test_check_evidence_refuses_the_generic_marker_oid():
    from keysteward.runners import pins

    root = "ab" * 32
    problems = pins.check_evidence({}, frozenset({("1.3.6.1.4.1.311.97.1.0", root)}))
    assert any("generic marker" in p for p in problems)


def test_check_evidence_reports_non_string_source_kinds_instead_of_raising():
    from keysteward.runners import pins

    oid = "1.3.6.1.4.1.311.97.456.789"
    root = "ab" * 32
    evidence = {"pins": [{"identity_eku": oid, "root_key_sha256": root,
                          "subject": pins.OP_SIGNER_SUBJECT,
                          "sources": [{"kind": "installed-binary", "identity_eku": oid,
                                       "root_key_sha256": root},
                                      {"kind": None, "identity_eku": oid,
                                       "root_key_sha256": root},
                                      {"kind": 7, "identity_eku": oid,
                                       "root_key_sha256": root},
                                      {"kind": ["x"], "identity_eku": oid,
                                       "root_key_sha256": root},
                                      {"kind": {"a": 1}, "identity_eku": oid,
                                       "root_key_sha256": root},
                                      {"identity_eku": oid, "root_key_sha256": root}]}]}  # fmt: skip
    problems = pins.check_evidence(evidence, frozenset({(oid, root)}))
    assert isinstance(problems, list)
    assert problems
    assert any("unknown kind" in p for p in problems)
    assert any("vendor-installer" in p for p in problems)


def test_the_default_pipe_and_service_names_are_the_documented_ones():
    assert winapi.PIPE_NAME == "\\\\.\\pipe\\keysteward"
    assert winapi.WINDOWS_SERVICE == "keysteward"
    assert cfg.default_socket_path() != winapi.PIPE_NAME or sys.platform == "win32"
