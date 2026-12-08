"""The macOS path of the `request` command closes its ports on every way out."""

import pytest

from keysteward import client_mach, client_request, config


class BrokenSource:
    """A source whose read fails with something the answer reader does not expect."""

    def __init__(self, failure: BaseException) -> None:
        self.failure = failure
        self.closed = 0

    def read(self, size: int, timeout: float) -> bytes:
        raise self.failure

    def close(self) -> None:
        self.closed += 1


def run_on_macos_path(monkeypatch: pytest.MonkeyPatch, source: BrokenSource) -> None:
    monkeypatch.setattr(config, "PLATFORM", "darwin")
    monkeypatch.setattr(client_mach, "open_request", lambda line, body: source)
    client_request.send("alpha", "GET", "/v1/things")


@pytest.mark.parametrize(
    "failure",
    [
        RuntimeError("an unexpected failure"),
        KeyError("an unexpected failure"),
        KeyboardInterrupt(),
    ],
    ids=["runtime-error", "key-error", "interrupt"],
)
def test_an_unexpected_failure_while_reading_the_head_closes_the_source(
    monkeypatch: pytest.MonkeyPatch, failure: BaseException
) -> None:
    source = BrokenSource(failure)
    with pytest.raises(type(failure)):
        run_on_macos_path(monkeypatch, source)
    # The real source tolerates a second close, as a socket does.
    assert source.closed >= 1


def test_a_failure_the_reader_expects_closes_the_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = BrokenSource(OSError("the port is gone"))
    with pytest.raises(client_request.RequestError):
        run_on_macos_path(monkeypatch, source)
    # The real source tolerates a second close, as a socket does.
    assert source.closed >= 1
