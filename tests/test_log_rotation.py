"""The log rotates by size, keeps every line, and `status` reports what it holds."""

import os
import re
import stat
import subprocess
import sys
import threading
from pathlib import Path
from typing import List

from keysteward import cli, daemon, rotating_log
from keysteward import config as cfg
from keysteward.rotating_log import RotatingLog, rotated_files, status_lines
from keysteward.service_windows import AuditFile

NOTICE = "keysteward: log rotated; earlier lines are in "
FAILED = "keysteward: log rotation failed"
NO_FOLLOW = "keysteward: log rotated but"
STAMPED = re.compile(r"^(keysteward:) \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ", re.M)


def unstamped(line: str) -> str:
    """The log's own notices carry a time after the prefix; drop it to compare the text."""
    return STAMPED.sub(r"\1 ", line)


def all_lines(path: Path) -> List[str]:
    """Every line the log holds, oldest file first, rotation notices left out."""
    files = [Path(p) for _, p in rotated_files(str(path))]
    files += [path] if path.exists() else []
    lines = []
    for one in files:
        lines.extend(one.read_text().splitlines())
    return [
        line
        for line in lines
        if not unstamped(line).startswith((NOTICE, FAILED, NO_FOLLOW))
    ]


def write_many(log: RotatingLog, count: int) -> List[str]:
    sent = [f"keysteward: request {n:04d} result=ok" for n in range(count)]
    for line in sent:
        log(line)
    return sent


def test_the_active_file_is_renamed_to_a_numbered_sibling_at_the_size(tmp_path):
    path = tmp_path / "broker.log"
    log = RotatingLog(str(path), max_bytes=200)
    write_many(log, 40)
    log.close()
    rotated = rotated_files(str(path))
    assert len(rotated) > 3
    assert [n for n, _ in rotated] == list(range(1, len(rotated) + 1))
    assert rotated[0][1].endswith("broker.log.000001")
    for _, name in rotated:
        assert os.path.getsize(name) <= 200
    assert path.stat().st_size <= 200


def test_no_line_is_lost_or_split_across_rotations(tmp_path):
    path = tmp_path / "broker.log"
    log = RotatingLog(str(path), max_bytes=150)
    sent = write_many(log, 200)
    log.close()
    assert all_lines(path) == sent


def test_each_rotation_says_where_the_earlier_lines_went(tmp_path):
    path = tmp_path / "broker.log"
    log = RotatingLog(str(path), max_bytes=150)
    write_many(log, 30)
    log.close()
    assert unstamped(path.read_text()).startswith(NOTICE + "broker.log.0000")
    assert STAMPED.match(path.read_text())


def test_a_rotated_file_is_never_deleted(tmp_path):
    path = tmp_path / "broker.log"
    log = RotatingLog(str(path), max_bytes=100)
    write_many(log, 300)
    log.close()
    assert len(rotated_files(str(path))) > 50
    assert len(all_lines(path)) == 300


def test_the_real_size_is_ten_mebibytes_and_the_windows_audit_file_rotates_there(
    tmp_path,
):
    assert rotating_log.MAX_BYTES == 10 * 1024 * 1024
    path = tmp_path / "audit.log"
    audit = AuditFile(str(path))
    line = "keysteward: " + "x" * 1000
    for _ in range(10 * 1024 + 400):
        audit(line)
    audit.close()
    assert len(rotated_files(str(path))) == 1
    assert os.path.getsize(rotated_files(str(path))[0][1]) <= 10 * 1024 * 1024


def test_the_windows_audit_file_keeps_its_line_ending_and_ascii_replace(tmp_path):
    path = tmp_path / "audit.log"
    audit = AuditFile(str(path))
    audit("keysteward: café")
    audit.close()
    assert path.read_bytes() == b"keysteward: caf?" + os.linesep.encode()


def test_the_new_file_keeps_the_mode_of_the_file_it_replaces(tmp_path):
    path = tmp_path / "broker.log"
    log = RotatingLog(str(path), max_bytes=100)
    log("first line of the log")
    os.chmod(path, 0o640)
    write_many(log, 10)
    log.close()
    assert rotated_files(str(path))
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    for _, name in rotated_files(str(path)):
        assert stat.S_IMODE(os.stat(name).st_mode) == 0o640
    # The writer creates the new file as the same account that created the old one.
    assert path.stat().st_uid == os.stat(rotated_files(str(path))[0][1]).st_uid


def test_a_failed_rename_keeps_logging_and_says_so_once(tmp_path, monkeypatch):
    path = tmp_path / "broker.log"
    log = RotatingLog(str(path), max_bytes=300)

    def refuse(*_args, **_kw):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(rotating_log.os, "rename", refuse)
    sent = write_many(log, 12)
    log.close()
    assert rotated_files(str(path)) == []
    text = path.read_text()
    assert unstamped(text).count(FAILED) == 1
    assert "PermissionError" in text
    assert [x for x in text.splitlines() if not unstamped(x).startswith(FAILED)] == sent


def test_a_failed_rotation_is_tried_again_after_another_file_of_lines(
    tmp_path, monkeypatch
):
    path = tmp_path / "broker.log"
    log = RotatingLog(str(path), max_bytes=300)
    real = os.rename
    calls = []

    def flaky(src, dst):
        calls.append(dst)
        if len(calls) == 1:
            raise OSError(5, "I/O error")
        real(src, dst)

    monkeypatch.setattr(rotating_log.os, "rename", flaky)
    sent = write_many(log, 60)
    log.close()
    assert len(calls) >= 2
    assert rotated_files(str(path))
    assert all_lines(path) == sent


def test_a_failure_to_open_the_new_file_keeps_logging_in_the_renamed_one(
    tmp_path, monkeypatch
):
    path = tmp_path / "broker.log"
    log = RotatingLog(str(path), max_bytes=300)
    real_open = os.open
    state = {"renamed": False}
    real_rename = os.rename

    def rename(src, dst):
        real_rename(src, dst)
        state["renamed"] = True

    def opener(name, *args, **kw):
        if state["renamed"] and name == str(path):
            state["renamed"] = False
            raise OSError(24, "Too many open files")
        return real_open(name, *args, **kw)

    monkeypatch.setattr(rotating_log.os, "rename", rename)
    monkeypatch.setattr(rotating_log.os, "open", opener)
    sent = write_many(log, 12)
    log.close()
    assert all_lines(path) == sent
    everything = "".join(Path(p).read_text() for _, p in rotated_files(str(path)))
    everything += path.read_text() if path.exists() else ""
    assert "Too many open files" in everything


def test_a_stop_between_the_rename_and_the_reopen_loses_no_line(tmp_path):
    path = tmp_path / "broker.log"
    sent = ["keysteward: before the stop 1", "keysteward: before the stop 2"]
    path.write_text("\n".join(sent) + "\n")
    os.rename(path, f"{path}.000001")  # the writer stopped right after this
    log = RotatingLog(str(path), max_bytes=200)
    log("keysteward: after the restart")
    log.close()
    assert all_lines(path) == sent + ["keysteward: after the restart"]


def test_numbers_continue_after_a_restart_and_nothing_is_overwritten(tmp_path):
    path = tmp_path / "broker.log"
    first = RotatingLog(str(path), max_bytes=100)
    sent = write_many(first, 20)
    first.close()
    before = len(rotated_files(str(path)))
    second = RotatingLog(str(path), max_bytes=100)
    sent += write_many(second, 20)
    second.close()
    assert len(rotated_files(str(path))) > before
    assert len(all_lines(path)) == len(sent)


def test_a_file_already_past_the_size_rotates_on_the_first_write(tmp_path):
    path = tmp_path / "broker.log"
    path.write_text("keysteward: old line\n" * 20)
    log = RotatingLog(str(path), max_bytes=100)
    log("keysteward: new line")
    log.close()
    assert len(rotated_files(str(path))) == 1
    assert path.read_text().splitlines()[-1] == "keysteward: new line"


def test_threads_never_interleave_inside_a_line(tmp_path):
    path = tmp_path / "broker.log"
    log = RotatingLog(str(path), max_bytes=500)
    sent = [
        f"keysteward: thread {t} line {n:03d} " + "y" * 20
        for t in range(4)
        for n in range(100)
    ]

    def run(chunk: List[str]) -> None:
        for line in chunk:
            log(line)

    threads = [threading.Thread(target=run, args=(sent[i::4],)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    log.close()
    assert sorted(all_lines(path)) == sorted(sent)


# ------------------------------- status report -------------------------------


def test_status_says_nothing_about_a_log_that_has_not_rotated(tmp_path):
    path = tmp_path / "broker.log"
    path.write_text("keysteward: serving\n")
    assert status_lines(str(path)) == []


def test_status_reports_the_rotated_count_and_the_total_size(tmp_path):
    path = tmp_path / "broker.log"
    (tmp_path / "broker.log.000001").write_bytes(b"a" * 1024 * 1024)
    (tmp_path / "broker.log.000002").write_bytes(b"b" * 1024 * 1024)
    path.write_bytes(b"c" * 512 * 1024)
    (tmp_path / "broker.log.old").write_bytes(b"not ours")
    lines = status_lines(str(path))
    assert lines == [f"log: 2 rotated file(s), 2.5 MiB in all, at {path}"]


def test_status_warns_past_the_threshold_and_says_who_deletes(tmp_path, monkeypatch):
    path = tmp_path / "broker.log"
    monkeypatch.setattr(rotating_log, "WARN_TOTAL_BYTES", 1000)
    (tmp_path / "broker.log.000001").write_bytes(b"a" * 2000)
    path.write_bytes(b"c" * 10)
    lines = status_lines(str(path))
    assert len(lines) == 2
    assert lines[1].startswith("warning: ")
    assert "never deletes" in lines[1]


def test_status_does_not_warn_at_or_under_the_threshold(tmp_path, monkeypatch):
    path = tmp_path / "broker.log"
    monkeypatch.setattr(rotating_log, "WARN_TOTAL_BYTES", 2010)
    (tmp_path / "broker.log.000001").write_bytes(b"a" * 2000)
    path.write_bytes(b"c" * 10)
    assert len(status_lines(str(path))) == 1


def test_the_status_command_prints_the_log_state(tmp_path, monkeypatch, capsys):
    path = tmp_path / "broker.log"
    (tmp_path / "broker.log.000001").write_bytes(b"a" * 100)
    path.write_bytes(b"b" * 100)
    monkeypatch.setenv("KEYSTEWARD_LOG", str(path))
    monkeypatch.setenv("KEYSTEWARD_STATUS", str(tmp_path / "no-such-status"))
    assert cli.status() == 2
    assert (
        f"log: 1 rotated file(s), 0.0 MiB in all, at {path}" in capsys.readouterr().out
    )


# ----------------------- the daemon owns rotation of stderr -----------------------

CHILD = """
import os, sys
from keysteward import daemon, rotating_log
rotating_log.MAX_BYTES = 120
daemon._sink = daemon._own_log()
assert daemon._sink is not None, "stderr is the log file, so the daemon owns it"
for n in range(30):
    daemon._log(f"line {n:02d}")
os.write(2, b"stray stderr after rotation\\n")
print("stray stdout after rotation", flush=True)
"""


def run_child(path: Path, stderr_target, **kw):
    env = {**os.environ, "KEYSTEWARD_LOG": str(path)}
    return subprocess.run(
        [sys.executable, "-I", "-c", CHILD],
        stdin=subprocess.DEVNULL,
        stdout=stderr_target,
        stderr=stderr_target,
        env=env,
        timeout=60,
        **kw,
    )


def test_the_daemon_rotates_the_file_start_gave_it_as_stderr(tmp_path):
    path = tmp_path / "broker.log"
    with open(path, "ab") as target:
        done = run_child(path, target)
    assert done.returncode == 0
    assert rotated_files(str(path))
    lines = [
        unstamped(x)
        for x in all_lines(path)
        if unstamped(x).startswith("keysteward: line")
    ]
    assert lines == [f"keysteward: line {n:02d}" for n in range(30)]
    assert all(STAMPED.match(x) for x in all_lines(path) if "line " in x)


def test_stray_output_follows_the_active_file_after_a_rotation(tmp_path):
    path = tmp_path / "broker.log"
    with open(path, "ab") as target:
        run_child(path, target)
    active = path.read_text()
    assert "stray stderr after rotation" in active
    assert "stray stdout after rotation" in active


def test_a_daemon_run_with_stderr_elsewhere_does_not_rotate_the_log_file(
    tmp_path, monkeypatch
):
    path = tmp_path / "broker.log"
    path.write_text("")
    monkeypatch.setenv("KEYSTEWARD_LOG", str(path))
    assert daemon._own_log() is None


def test_the_daemon_and_start_name_the_same_log_file(tmp_path, monkeypatch):
    monkeypatch.setenv("KEYSTEWARD_LOG", str(tmp_path / "x.log"))
    assert cli._paths()["log"] == cfg.log_path() == str(tmp_path / "x.log")
    monkeypatch.delenv("KEYSTEWARD_LOG")
    assert cli._paths()["log"] == cfg.log_path()


def test_output_written_to_the_file_by_another_descriptor_counts_toward_the_size(
    tmp_path,
):
    """A traceback written straight to stderr must not let the file outgrow the size."""
    path = tmp_path / "broker.log"
    log = RotatingLog(str(path), max_bytes=200)
    log("keysteward: first")
    with open(path, "ab") as stray:
        stray.write(b"stray line from a library\n" * 20)
    log("keysteward: second")
    log.close()
    assert len(rotated_files(str(path))) == 1
    assert path.read_text().splitlines()[-1] == "keysteward: second"
    assert all_lines(path).count("stray line from a library") == 20


def test_the_warning_threshold_is_one_gibibyte():
    assert rotating_log.WARN_TOTAL_BYTES == 1024**3


def test_a_failing_stdio_redirect_loses_no_line_and_is_said_in_the_log(tmp_path):
    path = tmp_path / "broker.log"

    def broken(_fd: int) -> None:
        raise OSError(9, "Bad file descriptor")

    log = RotatingLog(str(path), max_bytes=150, on_reopen=broken)
    sent = write_many(log, 30)
    log.close()
    assert all_lines(path) == sent
    assert "Bad file descriptor" in path.read_text()


def test_a_log_owned_by_another_account_is_not_rotated_and_says_so(
    tmp_path, monkeypatch
):
    path = tmp_path / "broker.log"
    log = RotatingLog(str(path), max_bytes=150)
    monkeypatch.setattr(rotating_log.os, "geteuid", lambda: os.getuid() + 1)
    sent = write_many(log, 30)
    log.close()
    assert rotated_files(str(path)) == []
    assert "belongs to another account" in path.read_text()
    assert all_lines(path) == sent


def test_a_redirect_failing_with_any_error_loses_no_line(tmp_path):
    path = tmp_path / "broker.log"

    def broken(_fd: int) -> None:
        raise RuntimeError("redirect went wrong")

    log = RotatingLog(str(path), max_bytes=150, on_reopen=broken)
    sent = write_many(log, 30)
    log.close()
    assert all_lines(path) == sent
    assert "redirect went wrong" in path.read_text()


def test_the_new_file_is_created_with_the_old_mode_not_a_wider_one(
    tmp_path, monkeypatch
):
    # A file created wider and narrowed afterwards can be opened for reading in
    # between, and that descriptor keeps reading every later line.
    path = tmp_path / "broker.log"
    path.touch()
    os.chmod(path, 0o600)
    log = RotatingLog(str(path), max_bytes=150)
    modes = []
    real_open = rotating_log.os.open

    def recording_open(name, flags, mode=0o777, *args, **kwargs):
        if os.fspath(name) == str(path) and not path.exists():
            modes.append(mode)
        return real_open(name, flags, mode, *args, **kwargs)

    monkeypatch.setattr(rotating_log.os, "open", recording_open)
    write_many(log, 30)
    log.close()
    assert rotated_files(str(path))
    assert modes and all(stat.S_IMODE(m) == 0o600 for m in modes)
