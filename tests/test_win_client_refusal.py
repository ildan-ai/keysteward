"""Every Windows client entry that would open the pipe refuses in this release.

The file name starts with the Windows prefix so the Windows runner collects it:
the checks patch the platform and use stand-ins, so they run on every system.
"""

import pytest

from keysteward import cli, client, config
from keysteward import cli_windows as cliw
from keysteward import client_windows as cw
from winfakes import FakeWin32


def opened_a_pipe(*args, **kwargs):
    raise AssertionError("the Windows client code ran: a pipe would be opened")


def test_request_on_windows_refuses_and_opens_no_pipe(monkeypatch):
    monkeypatch.setattr(config, "PLATFORM", "win32")
    monkeypatch.setattr(cw, "request", opened_a_pipe)
    win = FakeWin32()
    with pytest.raises(RuntimeError, match="in this release"):
        client.request("alpha", "POST", "/x", {}, b"body", win=win)
    assert win.opened == []


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_request_on_other_systems_still_reaches_the_client_code(monkeypatch, platform):
    monkeypatch.setattr(config, "PLATFORM", platform)
    seen = []
    monkeypatch.setattr(cw, "request", lambda *args, **kwargs: seen.append(args) or 7)
    assert client.request("alpha", "POST", "/x") == 7
    assert seen == [("alpha", "POST", "/x", None, b"")]


@pytest.mark.parametrize(
    "args",
    [
        ["start"],
        ["stop"],
        ["status"],
        ["request", "alpha", "POST", "/x"],
        ["request", "alpha", "POST"],
    ],
)
def test_every_command_that_talks_to_the_service_refuses_before_any_open(
    monkeypatch, capsys, args
):
    monkeypatch.setattr(config, "PLATFORM", "win32")
    for module in (cw, cliw):
        monkeypatch.setattr(module, "control", opened_a_pipe, raising=False)
        monkeypatch.setattr(module, "request", opened_a_pipe, raising=False)
        monkeypatch.setattr(module, "real_win32", opened_a_pipe)
    monkeypatch.setattr(cw, "_open", opened_a_pipe)
    for name in ("CLAUDECODE", "OPENCODE"):
        monkeypatch.delenv(name, raising=False)
    assert cli.main(args) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert "in this release" in err
    assert len(err.strip().splitlines()) == 1


def test_the_commands_that_do_not_talk_to_the_service_are_not_refused(
    monkeypatch, capsys
):
    monkeypatch.setattr(config, "PLATFORM", "win32")
    monkeypatch.setattr(cw, "_open", opened_a_pipe)
    assert cli.main(["service"]) == 2
    assert "usage:" in capsys.readouterr().err
