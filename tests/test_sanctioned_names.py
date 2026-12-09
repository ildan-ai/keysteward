"""The sanctioned names come from config and the code names no tool."""

import ast
import json
import os
import re
from pathlib import Path
from typing import List, Tuple

import pytest

from keysteward import config as cfg
from keysteward import errors as kerrors
from test_broker import SRC, proc, toml_text, verifier_for, write_tool

SANCTION_VARIABLE = re.compile(r"SANCTION|TOOL_NAMES")


def config_with(short_dir: Path, entries: List[Tuple[str, str]]) -> str:
    """A 0.2 config: each entry is a TOML table key and the tool path it names."""
    lines = [
        'services = ["EXAMPLE_API_KEY"]',
        'get_services = ["EXAMPLE_API_KEY"]',
        "",
        "[sanctioned]",
    ]
    for key, tool in entries:
        lines += [
            f"[sanctioned.{key}]",
            f"path = {json.dumps(tool)}",
            'services = ["EXAMPLE_API_KEY"]',
        ]
    path = short_dir / "config.toml"
    path.write_text("\n".join(lines) + "\n")
    path.chmod(0o600)
    return str(path)


@pytest.mark.parametrize(
    "key",
    ['"Tool"', '"tool\\n"', '"' + "a" * 33 + '"', '"a/b"', '""', '"-tool"', '"to ol"'],
    ids=[
        "uppercase",
        "trailing-newline",
        "33-chars",
        "slash",
        "empty",
        "dash-first",
        "space",
    ],
)
def test_a_name_outside_the_rule_is_refused_with_its_reason(short_dir, key):
    tool = write_tool(short_dir, "example-tool")
    path = config_with(short_dir, [(key, str(tool))])
    with pytest.raises(kerrors.BrokerError, match="sanctioned tool name .* is outside"):
        cfg.load_config(path)


def test_two_names_for_one_program_are_refused(short_dir):
    tool = write_tool(short_dir, "example-tool")
    link = short_dir / "other-name"
    link.symlink_to(tool)
    path = config_with(short_dir, [("one", str(tool)), ("two", str(link))])
    with pytest.raises(kerrors.BrokerError, match="name the same program"):
        cfg.load_config(path)


def test_a_relative_path_is_refused(short_dir):
    path = config_with(short_dir, [("one", "bin/tool")])
    with pytest.raises(kerrors.BrokerError, match="needs an absolute path"):
        cfg.load_config(path)


@pytest.mark.parametrize("count", [0, 17])
def test_the_table_holds_one_to_sixteen_entries(short_dir, count):
    entries = []
    for index in range(count):
        tool = write_tool(short_dir, f"tool-{index}")
        entries.append((f'"tool-{index}"', str(tool)))
    path = config_with(short_dir, entries)
    with pytest.raises(kerrors.BrokerError, match="1 to 16 tool paths"):
        cfg.load_config(path)


def test_sixteen_entries_load(short_dir):
    entries = []
    for index in range(16):
        tool = write_tool(short_dir, f"tool-{index}")
        entries.append((f'"tool-{index}"', str(tool)))
    assert len(cfg.load_config(config_with(short_dir, entries)).sanctioned) == 16


def test_names_that_are_not_the_old_three_load_and_are_served(short_dir):
    first = write_tool(short_dir, "acme-cli")
    second = write_tool(short_dir, "nightly_job")
    config = cfg.load_config(
        config_with(short_dir, [("acme-cli", str(first)), ("nightly_job", str(second))])
    )
    assert set(config.sanctioned) == {"acme-cli", "nightly_job"}
    procs = {10: proc(10, 1, str(second), ("nightly_job",))}
    verdict = verifier_for(procs, config.sanctioned).verify(None)
    assert verdict.tool == "nightly_job"


def hardcoded_name_lists(source: str) -> List[str]:
    """Variables that hold a fixed list of tool-name-like strings."""
    found: List[str] = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Assign):
            continue
        targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
        if not any(SANCTION_VARIABLE.search(t) for t in targets):
            continue
        strings = [
            v.value
            for v in ast.walk(node.value)
            if isinstance(v, ast.Constant) and isinstance(v.value, str)
        ]
        if len(strings) >= 2 and all(cfg.SANCTIONED_NAME.fullmatch(s) for s in strings):
            found += targets
    return found


def test_the_code_holds_no_list_of_tool_names():
    hits = {
        path.name: hardcoded_name_lists(path.read_text()) for path in SRC.rglob("*.py")
    }
    assert {k: v for k, v in hits.items() if v} == {}


def test_the_search_finds_a_fixed_list_of_names():
    assert hardcoded_name_lists('SANCTIONED_NAMES = ("alpha", "beta", "gamma")\n') == [
        "SANCTIONED_NAMES"
    ]
    assert hardcoded_name_lists('CODES = ("unknown-service", "not-loaded")\n') == []


@pytest.mark.skipif(
    not os.environ.get("KEYSTEWARD_FORBIDDEN_LITERALS"),
    reason="set KEYSTEWARD_FORBIDDEN_LITERALS to a comma-separated list of names",
)
def test_the_code_holds_none_of_the_names_an_operator_forbids():
    forbidden = [n for n in os.environ["KEYSTEWARD_FORBIDDEN_LITERALS"].split(",") if n]
    text = "".join(path.read_text() for path in SRC.rglob("*.py"))
    assert [n for n in forbidden if re.search(rf"[\"']{re.escape(n)}[\"']", text)] == []


def test_a_marker_name_outside_the_rule_is_refused(short_dir):
    tool = write_tool(short_dir)
    text = toml_text(
        {
            "services": ["EXAMPLE_API_KEY"],
            "get_services": ["EXAMPLE_API_KEY"],
            "sanctioned": {
                "my-llm-cli": {
                    "path": str(tool),
                    "services": ["EXAMPLE_API_KEY"],
                }
            },
            "agent_env_markers": ["lowercase"],
        }
    )
    path = short_dir / "config.toml"
    path.write_text(text)
    path.chmod(0o600)
    with pytest.raises(kerrors.BrokerError, match="agent_env_markers holds a name"):
        cfg.load_config(str(path))
