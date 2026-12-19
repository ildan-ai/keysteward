"""Shared pieces of the add command's tests: a config on disk, fake verbs, a fake `op`."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Callable, List

from test_broker import write_tool

if TYPE_CHECKING:
    from keysteward import keyadd

# One proxy service and one hand-out service; the program "cli" holds the proxy
# service and "batch" the hand-out one, because a program lists one kind only.
BASE = """# top comment stays
services = ["H1", "P1"]
vault = "Example"
get_services = ["H1"]

[proxy.P1]
host = "api.example.com"
header = "Authorization"
value_format = "Bearer {key}"

[sanctioned.cli]
path = "{cli}"
services = ["P1"]  # the proxy program

[sanctioned.batch]
path = "{batch}"
services = [
    "H1",
]
"""

PROXY_ARGS = [
    "P2",
    "--for",
    "cli",
    "--host",
    "api2.example.com",
    "--header",
    "X-Api-Key",
]
HAND_ARGS = ["H2", "--for", "batch", "--hand-out"]


def config_text(folder: Path, template: str = BASE) -> str:
    cli = write_tool(folder, "cli")
    batch = write_tool(folder, "batch")
    second = write_tool(folder, "second")
    return (
        template.replace("{cli}", str(cli))
        .replace("{batch}", str(batch))
        .replace("{second}", str(second))
    )


def plant(config_home: Path, template: str = BASE) -> Path:
    """The config at the default place, with real tool files beside it."""
    folder = config_home / "keysteward"
    folder.mkdir(parents=True)
    path = folder / "config.toml"
    path.write_text(config_text(folder, template))
    path.chmod(0o600)
    return path


@dataclass
class Calls:
    """Fake verbs that record the order they were called in."""

    order: List[str] = field(default_factory=list)
    status_codes: List[int] = field(default_factory=lambda: [2])
    stop_code: int = 0
    start_code: int = 0
    stopped: bool = True

    def deps(self, **over) -> "keyadd.Deps":
        from keysteward import keyadd

        def status() -> int:
            self.order.append("status")
            return (
                self.status_codes.pop(0)
                if len(self.status_codes) > 1
                else self.status_codes[0]
            )

        def stop() -> int:
            self.order.append("stop")
            return self.stop_code

        def start() -> int:
            self.order.append("start")
            return self.start_code

        return keyadd.Deps(
            status=status,
            stop=stop,
            start=start,
            stopped=lambda socket: self.stopped,
            **over,
        )


def parsed(path: Path) -> dict:
    return tomllib.loads(path.read_text())


def fake_op(folder: Path, monkeypatch) -> Path:
    """A password manager stand-in that leaves a mark when anything runs it."""
    bin_dir = folder / "fakebin"
    bin_dir.mkdir()
    mark = folder / "op-was-run"
    script = bin_dir / "op"
    script.write_text(f"#!/bin/sh\necho run >> {mark}\nexit 1\n")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    return mark


Fault = Callable[[str], None]
