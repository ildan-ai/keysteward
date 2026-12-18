"""Session grants at the surfaces that already existed before them.

These tests use only names the previous release had, so they fail by assertion
on that release (no label, no key, no verb) and pass once the grants are built.
"""

import re
import sys

import pytest

from keysteward import cli
from keysteward import config as cfg
from keysteward.errors import BrokerError
from test_broker import AllowAll, rig  # noqa: F401
from test_hand_out_mode import mixed_config
from test_operator_check import homes, run_verb  # noqa: F401

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix socket")


def test_a_hand_out_audit_line_ends_with_a_session_field_of_the_closed_grammar(rig):  # noqa: F811
    server = rig()
    assert server.get("ALPHA_API_KEY")["ok"] is True
    line = [x for x in server.lines if x.startswith("audit ")][-1]
    assert re.search(
        r" result=ok session=(s[0-9]{1,6}|p[0-9]{1,2}|detached|none|overflow|-)$", line
    )
    assert "tool=my-llm-cli result=ok" in line


def test_a_refused_audit_line_ends_with_a_session_field_too(rig):  # noqa: F811
    server = rig()
    assert server.get("NOT_A_SERVICE")["code"] == "unknown-service"
    line = [x for x in server.lines if x.startswith("audit ")][-1]
    assert line.endswith(" result=unknown-service session=-")


def test_the_session_cap_key_is_read_from_the_config(short_dir):
    path = mixed_config(short_dir, {"prog": ["H1"]}, session_max_per_hour=400)
    assert cfg.load_config(str(path)).session_max_per_hour == 400


def test_the_term_key_of_an_earlier_draft_is_still_an_unknown_field(short_dir):
    path = mixed_config(short_dir, {"prog": ["H1"]}, session_grant_hours=8)
    with pytest.raises(BrokerError, match="unknown config field session_grant_hours"):
        cfg.load_config(str(path))


def test_the_cut_verb_exists_and_refuses_a_label_outside_its_grammar(run_verb):  # noqa: F811
    code, out, err = run_verb(["cut-session", "../x"])
    assert (code, "usage: keysteward cut-session" in err) == (2, True)


def test_help_names_the_cut_verb(run_verb):  # noqa: F811
    code, out, err = run_verb(["--help"])
    assert code == 0 and "cut-session" in out


def test_the_status_verb_still_answers_without_a_status_file(run_verb):  # noqa: F811
    code, out, err = run_verb(["status"])
    assert code == 2
    assert cli.HINT in err
