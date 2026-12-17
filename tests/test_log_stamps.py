"""Every line the service writes to its log carries a time.

An audit line already carries its own and is left byte for byte as it was, because
readers match on its start and its end. Any other line gets the time right after
the `keysteward: ` prefix.
"""

import re
from typing import List

import pytest

from keysteward import daemon

STAMP = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ"
AUDIT = (
    "audit 1970-01-01T00:00:00Z service=ALPHA_API_KEY pid=7 mode=hand-out "
    "tool=my-llm-cli result=ok"
)


@pytest.fixture
def written(monkeypatch):
    lines: List[str] = []
    monkeypatch.setattr(daemon, "_sink", lines.append)
    return lines


@pytest.mark.parametrize(
    "text",
    [
        "serving ALPHA_API_KEY, BRAVO_API_KEY",
        "stopped",
        "op inject failed with status 1",
        "could not start: Permission denied",
        "limits reads_per_hour=60 reads_per_service_per_minute=10 source=a,b",
    ],
)
def test_a_start_stop_or_status_line_carries_a_time(written, text):
    daemon._log(text)
    assert re.fullmatch(rf"keysteward: {STAMP} {re.escape(text)}", written[0])


def test_an_audit_line_is_written_exactly_as_it_was(written):
    daemon._log(AUDIT)
    assert written == [f"keysteward: {AUDIT}"]


def test_a_message_that_only_starts_with_the_word_audit_still_gets_a_time(written):
    daemon._log("audit trail could not be written")
    assert re.fullmatch(
        rf"keysteward: {STAMP} audit trail could not be written", written[0]
    )


def test_a_line_on_the_terminal_carries_a_time_too(monkeypatch, capsys):
    monkeypatch.setattr(daemon, "_sink", None)
    daemon._log("stopped")
    assert re.fullmatch(rf"keysteward: {STAMP} stopped\n", capsys.readouterr().err)


def test_the_readers_of_the_audit_line_still_match_a_mixed_log(written):
    """The cutover's own patterns: ' audit ' anywhere, ' result=ok' at the end."""
    daemon._log("serving ALPHA_API_KEY")
    daemon._log(AUDIT)
    daemon._log("stopped")
    audit = [line for line in written if " audit " in line]
    assert audit == [f"keysteward: {AUDIT}"]
    assert audit[0].endswith(" mode=hand-out tool=my-llm-cli result=ok")
