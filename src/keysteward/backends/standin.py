"""The stand-in backend: throwaway values for tests and rehearsals."""

from __future__ import annotations

from typing import Tuple

from keysteward.backends.base import PLAIN_TOKEN
from keysteward.errors import BrokerError
from keysteward.table import KeyTable


def load_stand_in(table: KeyTable, services: Tuple[str, ...], value: str) -> None:
    """Throwaway values for a rehearsal broker: nothing is read from 1Password.

    Used by the memory-read measurement, so a successful read leaks nothing, and by
    rehearsals. The environment that selects it can never reach a real key.
    """
    values = {name: f"{value}-{name}".encode() for name in services}
    if not value or not all(PLAIN_TOKEN.fullmatch(v) for v in values.values()):
        raise BrokerError("the stand-in value must be one plain ASCII token")
    for name, encoded in values.items():
        table.load(name, encoded)
