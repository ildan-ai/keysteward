"""The stand-in backend: throwaway values for tests and rehearsals."""

from __future__ import annotations

from typing import Mapping, Optional, Tuple

from keysteward.backends.base import PLAIN_TOKEN
from keysteward.errors import BrokerError
from keysteward.table import KeyTable

STAND_IN_NEW = "KEYSTEWARD_STAND_IN_VALUE"
STAND_IN_OLD = "KEY_BROKER_STAND_IN_VALUE"


def stand_in_value(environ: Mapping[str, str]) -> Optional[str]:
    """The rehearsal selector: the new name wins when it is set, else the old one.

    A name that is set but empty is returned as the empty string and so fails in
    `load_stand_in`; it never falls through to the other name or to the real backend.
    The old name is read until the next major version.
    """
    if STAND_IN_NEW in environ:
        return environ[STAND_IN_NEW]
    return environ.get(STAND_IN_OLD)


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
