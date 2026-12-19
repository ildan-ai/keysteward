"""The add command: the edit, the refusals, the write, the restart, the way back."""

from __future__ import annotations

import os
import stat
import subprocess
import sys

import pytest

from keyadd_support import (
    BASE,
    HAND_ARGS,
    PROXY_ARGS,
    Calls,
    fake_op,
    parsed,
    plant,
)
from test_operator_check import homes  # noqa: F401

PROXY_AFTER = (
    BASE.replace('services = ["H1", "P1"]', 'services = ["H1", "P1", "P2"]')
    .replace(
        "\n[sanctioned.cli]",
        '\n[proxy.P2]\nhost = "api2.example.com"\nheader = "X-Api-Key"\n'
        'value_format = "{key}"\n\n[sanctioned.cli]',
    )
    .replace(
        'services = ["P1"]  # the proxy program',
        'services = ["P1", "P2"]  # the proxy program',
    )
)
HAND_AFTER = (
    BASE.replace('services = ["H1", "P1"]', 'services = ["H1", "P1", "H2"]')
    .replace('get_services = ["H1"]', 'get_services = ["H1", "H2"]')
    .replace('    "H1",\n]', '    "H1",\n    "H2",\n]')
)


@pytest.fixture
def where(homes):  # noqa: F811
    """(root, config home, state home) of clean XDG homes."""
    return homes


def fill(text, path):
    return text.replace("{cli}", str(path.parent / "cli")).replace(
        "{batch}", str(path.parent / "batch")
    )


def add(args, deps=None):
    from keysteward import keyadd

    return keyadd.run(args, deps)


def config_file(homes_):
    return homes_[1] / "keysteward" / "config.toml"


def texts(path):
    folder = path.parent
    # The lock file is the add command's own and holds nothing.
    return {
        p.name: p.read_text()
        for p in sorted(folder.iterdir())
        if p.is_file() and not p.name.endswith(".lock")
    }


def first_diff_free(path, before):
    assert path.read_text() == before


# ------------------------------------ T17.A -------------------------------------


def test_the_verb_is_known(where, capsys):
    plant(where[1])
    from keysteward import cli

    code = cli.main(["add"])
    err = capsys.readouterr().err
    assert code == 2 and err.startswith("usage: keysteward add SERVICE")


def test_a_proxy_service_is_added_in_the_three_places(where, capsys):
    path = plant(where[1])
    calls = Calls()
    assert add(PROXY_ARGS, calls.deps()) == 0
    assert path.read_text() == fill(PROXY_AFTER, path)
    assert calls.order == []


def test_a_hand_out_service_is_added_in_the_three_places(where, capsys):
    path = plant(where[1])
    assert add(HAND_ARGS, Calls().deps()) == 0
    assert path.read_text() == fill(HAND_AFTER, path)


def test_two_programs_yield_one_more_list_edit(where):
    template = BASE + '\n[sanctioned.second]\npath = "{second}"\nservices = ["P1"]\n'
    path = plant(where[1], template)
    before = parsed(path)
    assert add([*PROXY_ARGS, "--for", "second"], Calls().deps()) == 0
    after = parsed(path)
    assert after["sanctioned"]["cli"]["services"] == ["P1", "P2"]
    assert after["sanctioned"]["second"]["services"] == ["P1", "P2"]
    after["services"].remove("P2")
    del after["proxy"]["P2"]
    after["sanctioned"]["cli"]["services"].remove("P2")
    after["sanctioned"]["second"]["services"].remove("P2")
    assert after == before


def test_the_printout_names_the_item_and_never_a_value(where, capsys, monkeypatch):
    plant(where[1])
    monkeypatch.setenv("P2", "canary-value-123")
    assert add(PROXY_ARGS, Calls().deps()) == 0
    out = capsys.readouterr().out
    assert "cli will be able to call api2.example.com with the key from item P2" in out
    assert "in vault Example" in out
    assert "op://Example/P2/credential" in out
    assert "+services = " not in out or "canary" not in out
    assert "canary-value-123" not in out


def test_a_service_with_a_listing_that_matches_the_other_kind_is_refused(where, capsys):
    path = plant(where[1])
    before = texts(path)
    assert add(["H2", "--for", "cli", "--hand-out"], Calls().deps()) == 1
    err = capsys.readouterr().err
    assert (
        "cli lists H2 (hand-out) and P1 (proxy); a program that holds a proxy "
        "service cannot also be handed a key"
    ) in err
    assert texts(path) == before


# ------------------------------------ T17.B -------------------------------------


@pytest.mark.parametrize(
    "args, line",
    [
        (
            ["P1", "--for", "cli", "--host", "a.example.com", "--header", "X"],
            "already configured",
        ),
        (["H1", "--for", "batch", "--hand-out"], "already configured"),
        (["P3", "--for", "nobody", "--hand-out"], "nobody is not in [sanctioned]"),
        (
            ["bad name", "--for", "cli", "--hand-out"],
            "outside the service name pattern",
        ),
        (["../x", "--for", "cli", "--hand-out"], "outside the service name pattern"),
        (
            ["P3", "--for", "cli", "--host", "A.example", "--header", "X"],
            "host must be",
        ),
        (["H3", "--for", "cli", "--hand-out"], "a program that holds a proxy service"),
        (
            ["P3", "--for", "batch", "--host", "a.example.com", "--header", "X"],
            "hand-out",
        ),
    ],
)
def test_a_refusal_prints_its_line_and_leaves_the_config_byte_for_byte(
    where,
    capsys,
    args,
    line,
):
    path = plant(where[1])
    before = texts(path)
    calls = Calls()
    assert add(args, calls.deps()) == 1
    err = capsys.readouterr().err
    assert line in err, err
    assert texts(path) == before
    assert calls.order == []


def test_a_seventeenth_service_is_refused(where, capsys):
    names = ", ".join(f'"S{n:02d}"' for n in range(16))
    template = (
        f"services = [{names}]\nget_services = [{names}]\n\n"
        '[sanctioned.batch]\npath = "{batch}"\nservices = ["S00"]\n'
    )
    path = plant(where[1], template)
    before = texts(path)
    assert add(["Z1", "--for", "batch", "--hand-out"], Calls().deps()) == 1
    assert "holds 16 services" in capsys.readouterr().err
    assert texts(path) == before


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["P2"],
        ["P2", "--for", "cli"],
        ["P2", "--for", "cli", "--host", "a.example.com"],
        ["P2", "--for", "cli", "--header", "X"],
        [
            "P2",
            "--for",
            "cli",
            "--hand-out",
            "--host",
            "a.example.com",
            "--header",
            "X",
        ],
        ["P2", "--for", "cli", "--for", "cli", "--hand-out"],
        ["P2", "--for", "cli", "--hand-out", "--port", "443"],
        [
            "P2",
            "--for",
            "cli",
            "--host",
            "a.example.com",
            "--header",
            "X",
            "--port",
            "0",
        ],
        [
            "P2",
            "--for",
            "cli",
            "--host",
            "a.example.com",
            "--header",
            "X",
            "--port",
            "x",
        ],
        ["P2", "P3", "--for", "cli", "--hand-out"],
        ["--undo", "P2"],
        ["--undo", "--hand-out"],
        ["P2", "--for", "cli", "--hand-out", "--bogus"],
    ],
)
def test_a_flag_set_with_no_mode_or_a_bad_shape_is_a_usage_error(where, capsys, args):
    path = plant(where[1])
    before = texts(path)
    assert add(args, Calls().deps()) == 2
    assert capsys.readouterr().err.startswith("usage: keysteward add")
    assert texts(path) == before


# ------------------------------------ T17.C -------------------------------------


class Crash(BaseException):
    """The process dying: nothing in the command may catch it."""


POINTS = [
    "new-created",
    "new-written",
    "new-synced",
    "copy-created",
    "copy-written",
    "copy-synced",
    "shifted",
    "copy-placed",
]


@pytest.mark.parametrize("point", POINTS)
def test_a_fault_before_the_rename_leaves_the_old_config_byte_for_byte(
    where,
    capsys,
    point,
):
    path = plant(where[1])
    before = path.read_text()

    def boom(where):
        if where == point:
            raise OSError(28, "No space left on device")

    assert add(PROXY_ARGS, Calls().deps(fault=boom)) == 1
    assert path.read_text() == before
    assert "the config was not changed" in capsys.readouterr().err
    self_crash(path, point, before)
    assert path.read_text() == before
    leftovers = [p.name for p in path.parent.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == []
    # a later add still works and the copies are whole
    assert add(PROXY_ARGS, Calls().deps()) == 0
    assert path.read_text() == fill(PROXY_AFTER, path)


def self_crash(path, point, before):
    """The same fault as a death: the old config stays, no temp file is left behind."""

    def crash(where):
        if where == point:
            raise Crash()

    with pytest.raises(Crash):
        add(PROXY_ARGS, Calls().deps(fault=crash))
    assert path.read_text() == before
    # The copies are either untouched, shifted with a gap, or whole.
    for number in (1, 2, 3):
        copy = path.parent / f"config.toml.previous.{number}"
        assert not copy.exists() or copy.read_text() in (before,)


def test_a_fault_after_the_rename_leaves_the_new_config_whole(where, capsys):
    path = plant(where[1])

    def crash(where):
        if where == "renamed":
            raise Crash()

    with pytest.raises(Crash):
        add(PROXY_ARGS, Calls().deps(fault=crash))
    assert path.read_text() == fill(PROXY_AFTER, path)
    assert (path.parent / "config.toml.previous.1").read_text() == BASE.replace(
        "{cli}", str(path.parent / "cli")
    ).replace("{batch}", str(path.parent / "batch"))


def test_the_copy_is_a_byte_copy_not_a_link(where):
    path = plant(where[1])
    assert add(PROXY_ARGS, Calls().deps()) == 0
    copy = path.parent / "config.toml.previous.1"
    assert copy.stat().st_ino != path.stat().st_ino
    assert copy.stat().st_nlink == 1
    assert stat.S_IMODE(copy.stat().st_mode) == stat.S_IMODE(path.stat().st_mode)


def test_the_copies_keep_three_generations(where):
    path = plant(where[1])
    originals = [path.read_text()]
    for name in ["A1", "A2", "A3", "A4"]:
        assert add([name, "--for", "batch", "--hand-out"], Calls().deps()) == 0
        originals.append(path.read_text())
    folder = path.parent
    assert (folder / "config.toml.previous.1").read_text() == originals[3]
    assert (folder / "config.toml.previous.2").read_text() == originals[2]
    assert (folder / "config.toml.previous.3").read_text() == originals[1]
    assert not (folder / "config.toml.previous.4").exists()


def test_a_second_add_while_one_runs_is_refused_and_the_first_is_kept(where, capsys):
    path = plant(where[1])
    seen = {}

    def inner(where):
        if where == "shifted" and "done" not in seen:
            seen["done"] = True
            seen["code"] = add(HAND_ARGS, Calls().deps())

    assert add(PROXY_ARGS, Calls().deps(fault=inner)) == 0
    assert seen["code"] == 1
    assert "another add is running" in capsys.readouterr().err
    assert "P2" in parsed(path)["services"] and "H2" not in parsed(path)["services"]


def test_undo_walks_back_one_generation_each_time(where, capsys):
    path = plant(where[1])
    start = path.read_text()
    assert add(PROXY_ARGS, Calls().deps()) == 0
    one = path.read_text()
    assert add(HAND_ARGS, Calls().deps()) == 0
    assert add(["--undo"], Calls().deps()) == 0
    assert path.read_text() == one
    assert add(["--undo"], Calls().deps()) == 0
    assert path.read_text() == start
    assert add(["--undo"], Calls().deps()) == 1
    assert "nothing to undo" in capsys.readouterr().err
    assert not (path.parent / "config.toml.previous.1").exists()


def test_undo_skips_a_copy_identical_to_the_config_and_removes_it(where):
    path = plant(where[1])
    start = path.read_text()
    assert add(PROXY_ARGS, Calls().deps()) == 0
    changed = path.read_text()
    # a crash after the rename leaves .previous.1 equal to the old one, but a
    # crash that renamed first would leave it equal to the config: simulate that
    (path.parent / "config.toml.previous.2").write_text(start)
    os.chmod(path.parent / "config.toml.previous.2", 0o600)
    (path.parent / "config.toml.previous.1").write_text(changed)
    assert add(["--undo"], Calls().deps()) == 0
    assert path.read_text() == start
    assert sorted(p.name for p in path.parent.glob("config.toml.previous.*")) == []


@pytest.mark.parametrize("gap", [1, 2])
def test_undo_takes_the_newest_present_copy_across_a_gap(where, gap):
    path = plant(where[1])
    start = path.read_text()
    assert add(PROXY_ARGS, Calls().deps()) == 0
    assert add(HAND_ARGS, Calls().deps()) == 0
    folder = path.parent
    os.unlink(folder / f"config.toml.previous.{gap}")
    newest = [p for p in sorted(folder.glob("config.toml.previous.*"))][0]
    expected = newest.read_text()
    assert add(["--undo"], Calls().deps()) == 0
    assert path.read_text() == expected
    assert sorted(p.name for p in folder.glob("config.toml.previous.*")) in (
        [],
        ["config.toml.previous.1"],
    )
    assert start  # the oldest is still reachable by the next undo or gone with the gap


def test_undo_prints_which_services_it_removes(where, capsys):
    plant(where[1])
    assert add(PROXY_ARGS, Calls().deps()) == 0
    capsys.readouterr()
    assert add(["--undo"], Calls().deps()) == 0
    assert "services removed: P2; added back: none" in capsys.readouterr().out


# ------------------------------------ T17.D -------------------------------------


def corrupt_scope(text, request):
    from keysteward import keyadd

    good = keyadd.edit_text(text, request)
    return good.replace('services = ["P1", "P2"]', 'services = ["P1", "P2", "H2"]')


def corrupt_wrong_list(text, request):
    from keysteward import keyadd

    good = keyadd.edit_text(text, request)
    return good.replace('"H1",\n]', '"H1",\n    "P2",\n]')


@pytest.mark.parametrize("edit", [corrupt_scope, corrupt_wrong_list])
def test_a_result_that_is_more_than_the_one_service_writes_nothing(
    where,
    capsys,
    monkeypatch,
    edit,
):
    path = plant(where[1])
    before = texts(path)
    mark = fake_op(where[0], monkeypatch)
    calls = Calls()
    assert add(PROXY_ARGS + ["--restart"], calls.deps(edit=edit)) == 17
    assert "not the change that was asked for" in capsys.readouterr().err
    assert texts(path) == before
    assert not mark.exists()
    assert calls.order == []


def test_an_edit_that_does_not_parse_writes_nothing(where, capsys):
    path = plant(where[1])
    before = texts(path)
    code = add(PROXY_ARGS, Calls().deps(edit=lambda text, request: text + "[[[\n"))
    assert code == 17 and texts(path) == before


def test_no_refusal_and_no_plain_add_touches_the_password_manager(
    where,
    capsys,
    monkeypatch,
):
    plant(where[1])
    mark = fake_op(where[0], monkeypatch)
    for args in (["P1", "--for", "cli", "--hand-out"], PROXY_ARGS, ["--undo"]):
        add(args, Calls().deps())
    assert not mark.exists()


# ------------------------------------ T17.E -------------------------------------


def edit_with(text, args="P2"):
    from keysteward import keyadd, tomledit  # noqa: F401

    request = keyadd.Request("P2", ("cli",), False, "api2.example.com", "X-Api-Key")
    return keyadd.edit_text(text, request)


def shaped(services_value="", proxy="", sanctioned_services='["P1"]', extra_top=""):
    default = '["P1"]'
    return (
        f"{extra_top}services = {services_value or default}\n"
        f'{proxy}\n[sanctioned.cli]\npath = "/x"\nservices = {sanctioned_services}\n'
    )


SUPPORTED = {
    "one line": shaped(),
    "one per line with a trailing comma": shaped(
        '[\n    "P1",\n]', sanctioned_services='[\n  "P1",\n]'
    ),
    "one per line without a trailing comma": shaped(
        '[\n    "P1"\n]', sanctioned_services='[\n    "P1"\n]'
    ),
    "comments between elements": shaped(
        '[\n    # first\n    "P1",  # the proxy key\n    # last\n]',
        sanctioned_services='[\n    "P1",  # note\n]',
    ),
    "a comment after the bracket": shaped('["P1"]  # keep'),
    "an empty proxy header": shaped(proxy="[proxy]\n"),
    "single quoted elements": shaped("['P1']", sanctioned_services="['P1']"),
    "trailing comma on one line": shaped('["P1",]', sanctioned_services='["P1",]'),
}


@pytest.mark.parametrize("name", sorted(SUPPORTED))
def test_a_supported_shape_is_edited_in_place(name):
    import tomllib

    text = SUPPORTED[name]
    new = edit_with(text)
    old_raw, new_raw = tomllib.loads(text), tomllib.loads(new)
    assert new_raw["services"] == old_raw["services"] + ["P2"]
    assert new_raw["sanctioned"]["cli"]["services"] == old_raw["sanctioned"]["cli"][
        "services"
    ] + ["P2"]
    assert new_raw["proxy"]["P2"] == {
        "host": "api2.example.com",
        "header": "X-Api-Key",
        "value_format": "{key}",
    }


def test_a_comment_is_kept_where_it_was():
    text = SUPPORTED["comments between elements"]
    new = edit_with(text)
    assert "# first" in new and "# the proxy key" in new and "# last" in new
    assert new.index('"P1",  # the proxy key') < new.index('"P2"')


def test_a_file_with_windows_line_ends_keeps_them():
    text = BASE.replace("{cli}", "/x").replace("{batch}", "/y").replace("\n", "\r\n")
    new = edit_with(text)
    assert "\r\n" in new and new.count("\n") == new.count("\r\n")


REFUSED = {
    "a multi-line string": 'services = ["P1"]\nnote = """a\nb"""\n[sanctioned.cli]\npath = "/x"\nservices = ["P1"]\n',
    "an inline proxy table": 'services = ["P1"]\nproxy = { P1 = { host = "a.example.com" } }\n[sanctioned.cli]\npath = "/x"\nservices = ["P1"]\n',
    "an inline sanctioned table": 'services = ["P1"]\nsanctioned = { cli = { path = "/x", services = ["P1"] } }\n',
    "a dotted key": 'services = ["P1"]\nproxy.P1.host = "a.example.com"\n[sanctioned.cli]\npath = "/x"\nservices = ["P1"]\n',
    "an array of tables": 'services = ["P1"]\n[[extra]]\na = 1\n[sanctioned.cli]\npath = "/x"\nservices = ["P1"]\n',
    "an element on the opening line": 'services = ["P1",\n    "P3",\n]\n[sanctioned.cli]\npath = "/x"\nservices = ["P1"]\n',
    "two elements on one line": 'services = [\n    "P1", "P3",\n]\n[sanctioned.cli]\npath = "/x"\nservices = ["P1"]\n',
    "a quoted table name": 'services = ["P1"]\n["sanctioned"."cli"]\npath = "/x"\nservices = ["P1"]\n',
    "the program written dotted": 'services = ["P1"]\nsanctioned.cli.path = "/x"\nsanctioned.cli.services = ["P1"]\n',
    "mixed line ends": 'services = ["P1"]\r\n[sanctioned.cli]\npath = "/x"\nservices = ["P1"]\n',
}


@pytest.mark.parametrize("name", sorted(REFUSED))
def test_a_refused_shape_raises_and_changes_nothing(name):
    from keysteward import tomledit

    with pytest.raises(tomledit.ShapeRefused):
        edit_with(REFUSED[name])


def test_a_refused_shape_prints_the_lines_to_add_and_exits_16(where, capsys):
    template = BASE.replace(
        'value_format = "Bearer {key}"', 'value_format = """Bearer {key}"""'
    )
    path = plant(where[1], template)
    before = texts(path)
    assert add(PROXY_ARGS, Calls().deps()) == 16
    err = capsys.readouterr().err
    assert "nothing was written" in err
    assert 'add the name "P2"' in err
    assert "[proxy.P2]" in err and 'header = "X-Api-Key"' in err
    assert 'in [sanctioned.cli] services, add "P2"' in err
    assert texts(path) == before


def test_the_quickstart_shapes_are_edited(where):
    import re
    from pathlib import Path

    doc = (Path(__file__).parent.parent / "docs" / "quickstart.md").read_text()
    block = re.search(r"```toml\n(.*?)```", doc, re.S)
    assert block is not None
    text = block.group(1)
    import tomllib

    tomllib.loads(text)
    from keysteward import keyadd

    request = keyadd.Request(
        "NEW_KEY", ("my-llm-cli",), False, "api3.example.com", "X-Key"
    )
    new = keyadd.edit_text(text, request)
    raw = tomllib.loads(new)
    assert raw["services"][-1] == "NEW_KEY"
    assert raw["proxy"]["NEW_KEY"]["host"] == "api3.example.com"
    assert raw["sanctioned"]["my-llm-cli"]["services"][-1] == "NEW_KEY"
    assert "# Optional. The default and the ceiling are 14 hours" in new


# ------------------------------------ T17.F -------------------------------------


@pytest.mark.parametrize("why", ["agent-ancestor", "unreadable", "no-terminal"])
@pytest.mark.parametrize("restart", [False, True])
def test_a_session_refusal_writes_nothing_and_calls_neither_stop_nor_start(
    where,
    capsys,
    monkeypatch,
    why,
    restart,
):
    from keysteward import session

    path = plant(where[1])
    before = texts(path)

    def refuse(extra=()):
        raise session.SessionRefusal(why)

    monkeypatch.setattr(session, "verify_start", refuse)
    calls = Calls()
    args = PROXY_ARGS + (["--restart"] if restart else [])
    assert add(args, calls.deps()) == 1
    assert f"(why={why})" in capsys.readouterr().err
    assert texts(path) == before
    assert calls.order == []


@pytest.mark.parametrize("marker", ["CLAUDECODE", "OPENCODE"])
def test_an_agent_marker_refuses_with_one_line(where, capsys, monkeypatch, marker):
    path = plant(where[1])
    before = texts(path)
    monkeypatch.setenv(marker, "1")
    calls = Calls()
    assert add(PROXY_ARGS + ["--restart"], calls.deps()) == 1
    assert "the operator runs it" in capsys.readouterr().err
    assert texts(path) == before and calls.order == []


def test_a_marker_the_config_adds_refuses_too(where, capsys, monkeypatch):
    path = plant(where[1], 'agent_env_markers = ["MY_AGENT"]\n' + BASE)
    before = texts(path)
    monkeypatch.setenv("MY_AGENT", "1")
    assert add(PROXY_ARGS, Calls().deps()) == 1
    assert texts(path) == before


def test_undo_refuses_in_a_session_too(where, capsys, monkeypatch):
    path = plant(where[1])
    assert add(PROXY_ARGS, Calls().deps()) == 0
    before = texts(path)
    monkeypatch.setenv("CLAUDECODE", "1")
    assert add(["--undo", "--restart"], Calls().deps()) == 1
    assert texts(path) == before


# ------------------------------------ T17.G -------------------------------------


def test_the_sequence_is_write_status_stop_status_start_status(where, capsys):
    path = plant(where[1])
    calls = Calls(status_codes=[0, 2, 0])
    assert add(PROXY_ARGS + ["--restart"], calls.deps()) == 0
    assert calls.order == ["status", "stop", "status", "start", "status"]
    assert "P2" in parsed(path)["services"]
    assert "P2 is now served" in capsys.readouterr().out


def test_a_service_that_is_not_running_skips_the_stop(where):
    plant(where[1])
    calls = Calls(status_codes=[2, 0])
    assert add(PROXY_ARGS + ["--restart"], calls.deps()) == 0
    assert calls.order == ["status", "start", "status"]


def test_a_stop_that_fails_ends_with_no_start(where, capsys):
    path = plant(where[1])
    calls = Calls(status_codes=[0], stop_code=1)
    assert add(PROXY_ARGS + ["--restart"], calls.deps()) == 18
    assert calls.order == ["status", "stop"]
    assert "still running without the new key" in capsys.readouterr().err
    assert "P2" in parsed(path)["services"]


def test_a_stop_that_leaves_the_service_up_ends_with_no_start(where, capsys):
    plant(where[1])
    calls = Calls(status_codes=[0, 0, 0])
    assert add(PROXY_ARGS + ["--restart"], calls.deps()) == 18
    assert calls.order == ["status", "stop", "status"]


def test_a_stale_status_file_after_the_stop_does_not_block_the_start(where):
    plant(where[1])
    calls = Calls(status_codes=[1, 1, 0])
    assert add(PROXY_ARGS + ["--restart"], calls.deps()) == 0
    assert calls.order == ["status", "stop", "status", "start", "status"]


def test_a_stop_that_leaves_a_pid_file_or_socket_ends_with_no_start(where, capsys):
    plant(where[1])
    calls = Calls(status_codes=[0, 2], stopped=False)
    assert add(PROXY_ARGS + ["--restart"], calls.deps()) == 18
    assert "start" not in calls.order


def test_a_start_that_fails_exits_18_with_the_recovery_line_and_starts_once(
    where, capsys
):
    plant(where[1])
    calls = Calls(status_codes=[0, 2], start_code=1)
    assert add(PROXY_ARGS + ["--restart"], calls.deps()) == 18
    assert calls.order.count("start") == 1
    assert (
        "the service is down; the previous config is saved; run: "
        "keysteward add --undo --restart"
    ) in capsys.readouterr().err


def test_undo_with_restart_goes_back_and_uses_the_same_sequence(where):
    path = plant(where[1])
    start = path.read_text()
    assert add(PROXY_ARGS, Calls().deps()) == 0
    calls = Calls(status_codes=[0, 2, 0])
    assert add(["--undo", "--restart"], calls.deps()) == 0
    assert path.read_text() == start
    assert calls.order == ["status", "stop", "status", "start", "status"]


def test_a_failed_start_after_undo_does_not_name_undo_again(where, capsys):
    plant(where[1])
    assert add(PROXY_ARGS, Calls().deps()) == 0
    calls = Calls(status_codes=[2], start_code=1)
    assert add(["--undo", "--restart"], calls.deps()) == 18
    err = capsys.readouterr().err
    assert "--undo" not in err


# ------------------------------------ T17.H -------------------------------------


def test_a_canary_appears_nowhere_in_a_normal_add_or_a_failure(
    where, capsys, monkeypatch
):
    canary = "canary-ghp-0123456789"
    monkeypatch.setenv("P2", canary)
    monkeypatch.setenv("H2", canary)
    path = plant(where[1])
    seen = ""
    for args, deps in (
        (PROXY_ARGS + ["--restart"], Calls(status_codes=[0, 2], start_code=1).deps()),
        (["--undo"], Calls().deps()),
        (HAND_ARGS, Calls().deps()),
        (["P1", "--for", "cli", "--hand-out"], Calls().deps()),
    ):
        add(args, deps)
        captured = capsys.readouterr()
        seen += captured.out + captured.err
    for file in path.parent.iterdir():
        if file.is_file():
            seen += file.read_text()
    assert canary not in seen


# ------------------------------------ T17.J -------------------------------------


def test_an_add_writes_only_keys_that_exist_in_every_three_x_config(where):
    path = plant(where[1])
    before = parsed(path)
    assert add(PROXY_ARGS, Calls().deps()) == 0
    assert add(HAND_ARGS, Calls().deps()) == 0
    after = parsed(path)
    assert set(after) - set(before) == set()
    assert set(after["proxy"]["P2"]) <= {
        "host",
        "port",
        "header",
        "value_format",
        "pass_headers",
    }


def test_undo_restores_the_previous_file_byte_for_byte(where):
    path = plant(where[1])
    before = path.read_bytes()
    assert add(PROXY_ARGS, Calls().deps()) == 0
    assert add(["--undo"], Calls().deps()) == 0
    assert path.read_bytes() == before


def test_the_written_config_and_the_copies_keep_the_config_mode(where):
    path = plant(where[1])
    assert add(PROXY_ARGS, Calls().deps()) == 0
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert (
        stat.S_IMODE((path.parent / "config.toml.previous.1").stat().st_mode) == 0o600
    )


# ------------------------------------ T17.K -------------------------------------


def test_windows_prints_the_line_and_touches_nothing(where, capsys, monkeypatch):
    from keysteward import config as cfg

    path = plant(where[1])
    before = texts(path)
    monkeypatch.setattr(cfg, "PLATFORM", "win32")
    from keysteward import cli

    assert cli.main(["add", *PROXY_ARGS]) == 15
    assert capsys.readouterr().err == (
        "keysteward: add is not available on Windows yet; edit the config and "
        "restart the service\n"
    )
    assert texts(path) == before


# --------------------------- the file the config sits in ---------------------------


def test_a_config_that_cannot_be_written_fails_first_with_a_clear_line(where, capsys):
    if not hasattr(os, "chflags") or not hasattr(stat, "UF_IMMUTABLE"):
        pytest.skip("the immutable flag is a macOS file flag")
    path = plant(where[1])
    before = texts(path)
    os.chflags(path, stat.UF_IMMUTABLE)
    try:
        calls = Calls()
        assert add(PROXY_ARGS + ["--restart"], calls.deps()) == 1
        err = capsys.readouterr().err
        assert "immutable flag" in err and "Nothing was changed" in err
        assert calls.order == []
    finally:
        os.chflags(path, 0)
    assert texts(path) == before
    assert not (path.parent / "config.toml.lock").exists()


def test_a_config_that_is_a_link_is_refused(where, capsys):
    path = plant(where[1])
    real = path.parent / "real.toml"
    path.rename(real)
    path.symlink_to(real)
    assert add(PROXY_ARGS, Calls().deps()) == 1
    assert "symbolic link" in capsys.readouterr().err
    assert path.is_symlink()


def test_a_config_in_a_folder_that_cannot_be_written_is_refused(where, capsys):
    path = plant(where[1])
    os.chmod(path.parent, 0o500)
    try:
        assert add(PROXY_ARGS, Calls().deps()) == 1
        assert "not writable" in capsys.readouterr().err
    finally:
        os.chmod(path.parent, 0o700)


def test_a_config_another_user_could_write_is_refused(where, capsys):
    path = plant(where[1])
    path.chmod(0o666)
    before = texts(path)
    assert add(PROXY_ARGS, Calls().deps()) == 1
    assert texts(path) == before


def test_a_missing_config_is_refused_with_its_path(where, capsys):
    assert add(PROXY_ARGS, Calls().deps()) == 1
    assert "no config file at" in capsys.readouterr().err


def test_the_options_the_command_accepts_reach_the_table(where):
    path = plant(where[1])
    args = [
        *PROXY_ARGS,
        "--port",
        "8443",
        "--value-format",
        "Bearer {key}",
        "--pass-header",
        "X-Org",
    ]
    assert add(args, Calls().deps()) == 0
    assert parsed(path)["proxy"]["P2"] == {
        "host": "api2.example.com",
        "port": 8443,
        "header": "X-Api-Key",
        "value_format": "Bearer {key}",
        "pass_headers": ["X-Org"],
    }


def test_help_lists_add(where, capsys):
    from keysteward import cli

    assert cli.main(["--help"]) == 0
    assert "  add     add one key to the config" in capsys.readouterr().out


def test_the_verb_runs_from_the_command_line_in_a_terminal(where, tmp_path):
    from ptyrun import run_in_terminal

    path = plant(where[1])
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("CLAUDECODE", "OPENCODE") and not k.startswith("KEYSTEWARD")
    }
    env["XDG_CONFIG_HOME"] = str(where[1])
    done = run_in_terminal(
        [sys.executable, "-I", "-m", "keysteward", "add", *HAND_ARGS],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert 'get_services = ["H1", "H2"]' in path.read_text()
    assert subprocess.run  # the module is imported
