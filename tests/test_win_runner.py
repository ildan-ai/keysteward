"""The Windows backend program: found on the machine path, held open, signed and pinned."""

import copy
import subprocess
from typing import List

import pytest

from keysteward.errors import BrokerError
from keysteward.runners import make_op_checker
from keysteward.runners import pins as pinmod
from keysteward.runners import windows as rw
from keysteward.winapi import SID_SYSTEM, SignerFacts
from winfakes import EVERYONE_SID, USER_SID, FakeWin32

OP = r"C:\Program Files\1Password CLI\op.exe"
PIN = "ab" * 32
ROOT_KEY = "cd" * 32
IDENTITY_OID = "1.3.6.1.4.1.311.97.456.789"
SUBJECT = pinmod.OP_SIGNER_SUBJECT


class FakeChild:
    def __init__(self, win: FakeWin32, code=0, out=b"out", err=b"", hang=False) -> None:
        self.win = win
        self.returncode = code
        self.out, self.err, self.hang = out, err, hang
        self.killed = False
        self.locked_while_running: List[str] = []
        self.stdin = b""

    def communicate(self, stdin=None, timeout=None):
        if self.hang and not self.killed:
            raise subprocess.TimeoutExpired("op", timeout or 0)
        self.stdin = stdin or b""
        self.locked_while_running = list(self.win.locked)
        return self.out, self.err

    def kill(self) -> None:
        self.killed = True


class Spawner:
    def __init__(self, win: FakeWin32, **kwargs) -> None:
        self.win = win
        self.kwargs = kwargs
        self.calls: List[tuple] = []
        self.child = FakeChild(win, **kwargs)

    def __call__(self, argv, **options):
        self.calls.append((argv, options))
        return self.child


def rig(**child):
    win = FakeWin32()
    win.signers[OP] = SignerFacts(
        True, SUBJECT, PIN, frozenset({IDENTITY_OID}), ROOT_KEY
    )
    spawn = Spawner(win, **child)
    runner = rw.WindowsOpRunner(
        win, OP, pins=frozenset({(IDENTITY_OID, ROOT_KEY)}), spawn=spawn
    )
    return win, runner, spawn


def test_a_trusted_signed_pinned_program_runs_with_its_file_held_open():
    win, runner, spawn = rig(out=b"A=1\n")
    result = runner.run(["inject"], b"template", 5)
    assert (result.returncode, result.stdout) == (0, b"A=1\n")
    argv, options = spawn.calls[0]
    assert argv == [OP, "inject"]
    assert spawn.child.stdin == b"template"
    # Held open across the check and the spawn, and released afterwards.
    assert spawn.child.locked_while_running == [OP]
    assert win.locked == []
    assert options["close_fds"] is True
    assert options["creationflags"] == rw.CREATE_NO_WINDOW


def test_the_program_is_run_with_no_shell_and_three_pipes():
    _, runner, spawn = rig()
    runner.run(["inject", "--account", "x"], b"", 5)
    _, options = spawn.calls[0]
    assert options["stdin"] == options["stdout"] == options["stderr"] == subprocess.PIPE
    assert "shell" not in options


# ------------------------------- the refusals -------------------------------


def refused(runner, spawn, reason):
    with pytest.raises(BrokerError, match=reason):
        runner.run(["inject"], b"", 5)
    assert spawn.calls == []


def test_a_program_in_a_user_writable_folder_is_refused_and_never_run():
    win, runner, spawn = rig()
    win.writers[r"C:\Program Files\1Password CLI"] = frozenset({SID_SYSTEM, USER_SID})
    refused(runner, spawn, r"op: .* can be changed by .*" + USER_SID)


def test_a_program_in_a_world_writable_ancestor_is_refused():
    win, runner, spawn = rig()
    win.writers["C:\\"] = frozenset({EVERYONE_SID})
    refused(runner, spawn, "can be changed by")


def test_an_unsigned_program_or_a_failed_signature_check_is_refused():
    win, runner, spawn = rig()
    win.signers[OP] = SignerFacts(
        False, SUBJECT, PIN, frozenset({IDENTITY_OID}), ROOT_KEY
    )
    refused(runner, spawn, "no valid signature")


def test_a_program_signed_by_another_subject_is_refused():
    win, runner, spawn = rig()
    win.signers[OP] = SignerFacts(
        True, "CN=Someone Else", PIN, frozenset({IDENTITY_OID}), ROOT_KEY
    )
    refused(runner, spawn, "another subject")


def test_a_valid_signature_with_the_right_subject_and_the_pinned_oid_but_a_different_root_key_is_refused():
    """A rogue CA that writes the same identity OID is not trusted."""
    win, runner, spawn = rig()
    win.signers[OP] = SignerFacts(
        True, SUBJECT, PIN, frozenset({IDENTITY_OID}), "ef" * 32
    )
    refused(runner, spawn, "not pinned")


def test_no_pin_recorded_means_no_run():
    win = FakeWin32()
    win.signers[OP] = SignerFacts(
        True, SUBJECT, PIN, frozenset({IDENTITY_OID}), ROOT_KEY
    )
    spawn = Spawner(win)
    runner = rw.WindowsOpRunner(win, OP, pins=frozenset(), spawn=spawn)
    refused(runner, spawn, "no signer pin is recorded")


def test_an_empty_pin_set_refuses_even_a_matching_signer():
    win = FakeWin32()
    win.signers[OP] = SignerFacts(
        True, SUBJECT, PIN, frozenset({IDENTITY_OID}), ROOT_KEY
    )
    runner = rw.WindowsOpRunner(win, OP, pins=frozenset(), spawn=Spawner(win))
    with pytest.raises(BrokerError, match="no signer pin"):
        runner.run(["inject"], b"", 5)


def test_a_swap_during_the_check_fails_with_a_sharing_violation():
    win, runner, spawn = rig()

    def violation(path):
        raise OSError(32, "sharing violation")

    win.open_locked = violation  # type: ignore[method-assign]
    refused(runner, spawn, "cannot hold or check op.exe")


def test_the_file_is_released_even_when_the_signature_check_fails():
    win, runner, spawn = rig()
    win.signers[OP] = SignerFacts(False, "", "")
    with pytest.raises(BrokerError):
        runner.run(["inject"], b"", 5)
    assert win.locked == []


def test_a_program_that_does_not_finish_is_killed_and_refused():
    win, runner, spawn = rig(hang=True)
    with pytest.raises(BrokerError, match="did not finish in time"):
        runner.run(["inject"], b"", 5)
    assert spawn.child.killed
    assert win.locked == []


def test_a_program_that_cannot_start_is_refused_with_no_value():
    win, runner, spawn = rig()

    def fail(*args, **kwargs):
        raise OSError(2, "no such file")

    runner = rw.WindowsOpRunner(
        win, OP, pins=frozenset({(IDENTITY_OID, ROOT_KEY)}), spawn=fail
    )
    with pytest.raises(BrokerError, match="cannot start op"):
        runner.run(["inject"], b"", 5)


# --------------------------------- the search -------------------------------


def test_the_first_match_on_the_machine_path_is_the_one_checked():
    win = FakeWin32()
    win.path_entries = [r"C:\Evil", r"C:\Program Files\1Password CLI"]
    found = rw.find_program(win, lambda path: True)
    assert found == r"C:\Evil\op.exe"


def test_an_untrusted_program_earlier_on_the_path_is_a_refusal_not_a_skip():
    win = FakeWin32()
    win.path_entries = [r"C:\Evil", r"C:\Program Files\1Password CLI"]
    win.writers[r"C:\Evil"] = frozenset({EVERYONE_SID})
    win.signers[OP] = SignerFacts(
        True, SUBJECT, PIN, frozenset({IDENTITY_OID}), ROOT_KEY
    )
    spawn = Spawner(win)
    runner = rw.WindowsOpRunner(
        win,
        rw.find_program(win, lambda p: True),
        pins=frozenset({(IDENTITY_OID, ROOT_KEY)}),
        spawn=spawn,
    )
    refused(runner, spawn, r"C:\\Evil")


def test_a_missing_program_is_a_refusal():
    win = FakeWin32()
    win.path_entries = [r"C:\a", r"C:\b"]
    with pytest.raises(BrokerError, match="was not found"):
        rw.find_program(win, lambda path: False)


def test_the_search_uses_only_the_machine_path():
    win = FakeWin32()
    win.path_entries = [r"C:\machine"]
    seen: List[str] = []
    rw.find_program(win, lambda path: seen.append(path) or True)
    assert seen == [r"C:\machine\op.exe"]


def test_the_windows_runner_is_chosen_on_windows_through_the_seam(monkeypatch):
    win = FakeWin32()
    win.path_entries = [r"C:\x"]
    monkeypatch.setattr("os.path.isfile", lambda path: True)
    assert isinstance(make_op_checker("", "win32", win=win), rw.WindowsOpRunner)


def test_a_platform_with_no_runner_still_says_why():
    with pytest.raises(BrokerError, match="macOS or Linux with op on PATH"):
        make_op_checker("", "freebsd")


# -------------------------------- pin evidence -------------------------------

GOOD = {
    "pins": [
        {
            "identity_eku": IDENTITY_OID,
            "root_key_sha256": ROOT_KEY,
            "subject": SUBJECT,
            "sources": [
                {
                    "kind": "installed-binary",
                    "where": "the installed file",
                    "identity_eku": IDENTITY_OID,
                    "root_key_sha256": ROOT_KEY,
                    "signer_key_sha256": PIN,
                    "signer_valid": "2026-11-29 to 2026-12-02",
                },
                {
                    "kind": "vendor-installer",
                    "where": "the vendor download",
                    "identity_eku": IDENTITY_OID,
                    "root_key_sha256": ROOT_KEY,
                    "signer_key_sha256": "ef" * 32,
                    "signer_valid": "2025-10-26 to 2025-10-29",
                },
            ],
        }
    ]
}


def test_two_agreeing_sources_support_the_pin():
    assert pinmod.check_evidence(GOOD, frozenset({(IDENTITY_OID, ROOT_KEY)})) == []


def test_no_pins_and_no_evidence_is_consistent():
    assert pinmod.check_evidence({}, frozenset()) == []


def mutated(change) -> dict:
    evidence = copy.deepcopy(GOOD)
    change(evidence["pins"][0])
    return evidence


@pytest.mark.parametrize(
    "change, reason",
    [
        (lambda e: e["sources"].pop(), "1 agreeing source kind"),
        (
            lambda e: e["sources"][1].update(kind="installed-binary"),
            "1 agreeing source kind",
        ),
        (
            lambda e: e["sources"][1].update(identity_eku="1.3.6.1.4.1.311.97.999.888"),
            "another identity",
        ),
        (
            lambda e: e["sources"][1].update(root_key_sha256="ff" * 32),
            "another identity",
        ),
        (lambda e: e.update(sources=[]), "0 agreeing source kind"),
        (lambda e: e.update(sources="two"), "has no sources"),
        (lambda e: e.update(subject="CN=Other"), "another signer subject"),
    ],
    ids=[
        "one-source",
        "same-kind-twice",
        "different-oid",
        "different-root",
        "none",
        "not-a-list",
        "subject",
    ],
)
def test_evidence_that_does_not_name_two_agreeing_sources_is_refused(change, reason):
    problems = pinmod.check_evidence(
        mutated(change), frozenset({(IDENTITY_OID, ROOT_KEY)})
    )
    assert any(reason in problem for problem in problems), problems


def test_a_pin_with_no_evidence_entry_is_refused():
    assert pinmod.check_evidence({"pins": []}, frozenset({(IDENTITY_OID, ROOT_KEY)}))[
        0
    ].endswith("has no evidence")


def test_a_pin_with_non_identity_oid_is_refused():
    problems = pinmod.check_evidence({}, frozenset({("1.3.6.1.5.5.7.3.3", ROOT_KEY)}))
    assert any("not a Microsoft identity OID" in p for p in problems), problems


def test_a_pin_with_the_generic_marker_oid_is_refused():
    problems = pinmod.check_evidence(
        {}, frozenset({("1.3.6.1.4.1.311.97.1.0", ROOT_KEY)})
    )
    assert any("generic marker" in p for p in problems), problems


def test_a_pin_with_a_non_sha256_root_key_is_refused():
    problems = pinmod.check_evidence({}, frozenset({(IDENTITY_OID, "ZZ" * 32)}))
    assert any("not a lowercase SHA-256" in p for p in problems), problems


def test_the_shipped_evidence_file_supports_the_shipped_pins():
    import json
    from pathlib import Path

    evidence = json.loads(
        (
            Path(__file__).resolve().parent.parent
            / "docs"
            / "op-signer-pin-evidence.json"
        ).read_text()
    )
    assert pinmod.check_evidence(evidence, pinmod.OP_IDENTITY_PINS) == []


# ------------------------ new identity-pin runner tests -----------------------


def test_the_runner_refuses_a_valid_signature_with_right_subject_and_pinned_oid_but_a_different_root_key():
    """A certificate authority that writes the same OID must not be trusted."""
    DIFFERENT_ROOT = "dd" * 32
    win = FakeWin32()
    win.signers[OP] = SignerFacts(
        True, SUBJECT, PIN, frozenset({IDENTITY_OID}), DIFFERENT_ROOT
    )
    spawn = Spawner(win)
    runner = rw.WindowsOpRunner(
        win, OP, pins=frozenset({(IDENTITY_OID, ROOT_KEY)}), spawn=spawn
    )
    refused(runner, spawn, "not pinned")


def test_the_runner_refuses_the_pinned_root_with_no_identity_oid():
    """The signer has the pinned root but no identity EKU at all."""
    win = FakeWin32()
    win.signers[OP] = SignerFacts(True, SUBJECT, PIN, frozenset(), ROOT_KEY)
    spawn = Spawner(win)
    runner = rw.WindowsOpRunner(
        win, OP, pins=frozenset({(IDENTITY_OID, ROOT_KEY)}), spawn=spawn
    )
    refused(runner, spawn, "not pinned")


def test_the_runner_refuses_the_pinned_identity_when_the_root_could_not_be_read():
    """A chain read that fails gives an empty root key, which must never pass."""
    win = FakeWin32()
    win.signers[OP] = SignerFacts(True, SUBJECT, PIN, frozenset({IDENTITY_OID}), "")
    spawn = Spawner(win)
    runner = rw.WindowsOpRunner(
        win, OP, pins=frozenset({(IDENTITY_OID, ROOT_KEY)}), spawn=spawn
    )
    refused(runner, spawn, "not pinned")


def test_the_runner_refuses_another_identity_oid_under_the_pinned_root():
    """Another validated identity under the same root is not the vendor's."""
    win = FakeWin32()
    win.signers[OP] = SignerFacts(
        True, SUBJECT, PIN, frozenset({"1.3.6.1.4.1.311.97.111.222"}), ROOT_KEY
    )
    spawn = Spawner(win)
    runner = rw.WindowsOpRunner(
        win, OP, pins=frozenset({(IDENTITY_OID, ROOT_KEY)}), spawn=spawn
    )
    refused(runner, spawn, "not pinned")


def test_the_runner_refuses_the_pinned_root_with_only_the_generic_marker():
    """Having only ``1.3.6.1.4.1.311.97.1.0`` is not an identity."""
    win = FakeWin32()
    win.signers[OP] = SignerFacts(
        True,
        SUBJECT,
        PIN,
        frozenset({"1.3.6.1.4.1.311.97.1.0"}),
        ROOT_KEY,
    )
    spawn = Spawner(win)
    runner = rw.WindowsOpRunner(
        win, OP, pins=frozenset({(IDENTITY_OID, ROOT_KEY)}), spawn=spawn
    )
    refused(runner, spawn, "not pinned")


def test_the_runner_accepts_two_different_leaf_keys_with_the_same_pinned_oid_and_root():
    """The measured case: each certificate has its own leaf key."""
    win = FakeWin32()
    win.signers[OP] = SignerFacts(
        True, SUBJECT, "ee" * 32, frozenset({IDENTITY_OID}), ROOT_KEY
    )
    spawn = Spawner(win)
    runner = rw.WindowsOpRunner(
        win, OP, pins=frozenset({(IDENTITY_OID, ROOT_KEY)}), spawn=spawn
    )
    result = runner.run(["inject"], b"", 5)
    assert result.returncode == 0
