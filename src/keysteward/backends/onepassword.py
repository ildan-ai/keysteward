"""The 1Password backend: one `op inject` call reads every item."""

from __future__ import annotations

from typing import Dict

from keysteward.backends.base import PLAIN_TOKEN
from keysteward.backends.op_error import KEY_FIELD, describe
from keysteward.config import Config
from keysteward.errors import BrokerError
from keysteward.runners.base import OpRunner
from keysteward.table import KeyTable

# A person approves the read, so it is bounded loosely.
READ_TIMEOUT_SECONDS = 300


def read_keys(config: Config, table: KeyTable, runner: OpRunner) -> None:
    """One `op inject` call reads every item, so one approval covers all of them.

    The template holds references, never values, and goes in on stdin. A failure
    shows op's error only as words from a closed list (see `op_error`), so the
    text can name a service and carries no value that op returned.
    """
    template = "".join(
        f"{name}={{{{ op://{config.vault}/{name}/{KEY_FIELD} }}}}\n"
        for name in config.services
    )
    account = ["--account", config.account] if config.account else []
    result = runner.run(["inject", *account], template.encode(), READ_TIMEOUT_SECONDS)
    if result.returncode != 0:
        said = describe(config, result.stderr, result.stdout)
        suffix = f"; op said: {said}" if said else ""
        raise BrokerError(f"op inject failed with status {result.returncode}{suffix}")
    found: Dict[str, bytes] = {}
    # Split on the line feed only: `splitlines` would also eat a carriage return
    # that belongs to a value and let a damaged value pass as a clean one.
    lines = result.stdout.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    for line in lines:
        label, _, value = line.partition(b"=")
        found[label.decode(errors="replace")] = value
    # A value holding a line break would otherwise add a record that overwrites
    # another service's entry. Exactly one record per configured service.
    if len(lines) != len(config.services) or len(found) != len(lines):
        raise BrokerError(
            "op inject returned a different set of records than the services asked for"
        )
    for name in config.services:
        value = found.get(name, b"")
        if not PLAIN_TOKEN.fullmatch(value):
            raise BrokerError(
                f"the item for {name} is missing, empty or not one plain ASCII token"
            )
    for name in config.services:
        table.load(name, found[name])
