"""`start` shows the socket, log and status paths, and what moved them, before the approval."""

import pytest

from keysteward import cli
from test_broker import write_config


class StoppedBeforeApproval(Exception):
    """Raised by the stand-in launch: the approval comes after this point."""


@pytest.fixture
def start_run(tmp_path, monkeypatch, capsys):
    """Run `start` up to the launch, and return what it printed."""
    for name in (
        "CLAUDECODE",
        "OPENCODE",
        "KEY_BROKER_SOCKET",
        "KEY_BROKER_LOG",
        "KEY_BROKER_STATUS",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("KEY_BROKER_CONFIG", str(write_config(tmp_path)))
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)

    def launch(paths):
        raise StoppedBeforeApproval

    monkeypatch.setattr(cli, "_launch", launch)

    def run():
        with pytest.raises(StoppedBeforeApproval):
            cli.start()
        return capsys.readouterr().out

    return run


def test_start_prints_the_three_paths_before_the_launch(start_run, tmp_path):
    out = start_run()
    assert "paths this start will use:" in out
    assert "  socket: " in out and "keysteward.sock (default)" in out
    assert "  log: " in out and "(default)" in out.split("  log: ")[1].splitlines()[0]
    assert (
        "  status: " in out
        and "(default)" in out.split("  status: ")[1].splitlines()[0]
    )


def test_start_says_when_a_variable_moved_a_path(start_run, monkeypatch, tmp_path):
    monkeypatch.setenv("KEY_BROKER_SOCKET", str(tmp_path / "planted.sock"))
    monkeypatch.setenv("KEY_BROKER_LOG", str(tmp_path / "planted.log"))
    monkeypatch.setenv("KEY_BROKER_STATUS", str(tmp_path / "planted-status"))
    out = start_run()
    assert f"socket: {tmp_path / 'planted.sock'} (set by KEY_BROKER_SOCKET)" in out
    assert f"log: {tmp_path / 'planted.log'} (set by KEY_BROKER_LOG)" in out
    assert f"status: {tmp_path / 'planted-status'} (set by KEY_BROKER_STATUS)" in out


def test_the_block_comes_after_the_limits_line_and_is_the_last_thing_before_the_launch(
    start_run,
):
    out = start_run()
    assert out.index("limits:") < out.index("paths this start will use:")


def test_the_socket_source_follows_the_client_order():
    assert (
        cli.path_sources("/x/s", {"KEY_BROKER_SOCKET": "/y/s"})["socket"]
        == "KEY_BROKER_SOCKET"
    )
    assert cli.path_sources("/x/s", {})["socket"] == "config"
    assert cli.path_sources(None, {})["socket"] == "default"
    assert cli.path_sources(None, {"KEY_BROKER_SOCKET": ""})["socket"] == "default"


def test_the_block_text_has_no_dashes():
    sources = {"socket": "config", "log": "KEY_BROKER_LOG", "status": "default"}
    text = "\n".join(cli.effective_path_lines("/a", "/b", "/c", sources))
    assert "—" not in text and "–" not in text
    assert "/b (set by KEY_BROKER_LOG)" in text and "/a (config)" in text


def test_control_characters_in_a_path_are_shown_escaped():
    sources = {"socket": "KEY_BROKER_SOCKET", "log": "default", "status": "default"}
    planted = "/run/x\n  status: /safe (default)\x1b[2J"
    lines = cli.effective_path_lines(planted, "/b", "/c", sources)
    assert len(lines) == 4
    assert all(line.isprintable() for line in lines[1:])
    assert "\\n" in lines[1] and "\\x1b" in lines[1]


def test_a_path_with_ordinary_text_is_shown_unchanged():
    sources = {"socket": "default", "log": "default", "status": "default"}
    lines = cli.effective_path_lines("C:\\ProgramData\\x y", "/b", "/c", sources)
    assert lines[1] == "  socket: C:\\ProgramData\\x y (default)"


def test_an_empty_variable_resolves_to_the_default_as_the_label_says(
    start_run, monkeypatch, tmp_path
):
    from keysteward import config as cfg

    monkeypatch.setenv("KEY_BROKER_SOCKET", "")
    loaded = cfg.load_config(str(write_config(tmp_path)))
    assert cfg.socket_path(loaded) == cfg.default_socket_path()
    assert cli.path_sources(loaded.socket_override, {"KEY_BROKER_SOCKET": ""}) == {
        "socket": "default",
        "log": "default",
        "status": "default",
    }
