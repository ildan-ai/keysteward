"""The backend interface: what the server side needs from a place that holds secrets."""

from __future__ import annotations

import re
from typing import Protocol

from keysteward.config import Config
from keysteward.runners.base import OpRunner
from keysteward.table import KeyTable

# A key is one run of printable ASCII, so a stray byte never reaches a decode or a log.
PLAIN_TOKEN = re.compile(rb"[\x21-\x7e]{1,4096}")


class Backend(Protocol):
    """Reads one plain token per configured service into the table.

    A runner that has already checked the backend program is passed in. A failure
    raises `BrokerError`, naming a service at most and never a value. The server,
    the table and the peer modules import no backend.
    """

    def __call__(self, config: Config, table: KeyTable, runner: OpRunner) -> None: ...
