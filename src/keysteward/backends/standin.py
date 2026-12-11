"""The stand-in backend: throwaway values for tests and rehearsals."""

from __future__ import annotations

from typing import Mapping, Optional, Tuple

from keysteward.backends.base import PLAIN_TOKEN
from keysteward.errors import BrokerError
from keysteward.table import KeyTable

STAND_IN_NEW = "KEYSTEWARD_STAND_IN_VALUE"
# The selector a release before 3.0.0 read. It is never read now, and it is not
# ignored either: ignoring it would read the real backend in a run that meant a
# stand-in, so setting it is refused.
STAND_IN_PREVIOUS = "KEY_BROKER_STAND_IN_VALUE"
OLD_SELECTOR_REFUSAL = (
    "a rehearsal variable under the previous product name is set; "
    f"unset it, or use {STAND_IN_NEW}"
)


def old_selector_refusal(environ: Mapping[str, str]) -> Optional[str]:
    """The refusal text when the previous release's selector is set, else None.

    Set but empty counts as set. The text names no variable of the old name and
    holds no value.
    """
    return OLD_SELECTOR_REFUSAL if STAND_IN_PREVIOUS in environ else None


def stand_in_value(environ: Mapping[str, str]) -> Optional[str]:
    """The rehearsal selector, or None when the run reads the real backend.

    A name that is set but empty is returned as the empty string and so fails in
    `load_stand_in`; it never falls through to the real backend. The previous
    release's name raises before anything is read.
    """
    refusal = old_selector_refusal(environ)
    if refusal is not None:
        raise BrokerError(refusal)
    return environ.get(STAND_IN_NEW)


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
