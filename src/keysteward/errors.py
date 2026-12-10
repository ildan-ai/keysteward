"""Errors shared by every module.

The client failures are typed: each keeps the frozen stderr text and adds an
exit code and a kind, so the CLI can exit by the contract and can also print
one opt-in JSON line. Every client error is a `RuntimeError`, so callers that
catch `RuntimeError` keep working.
"""

from __future__ import annotations

import json
import os
import sys
from typing import List, Optional, Tuple

__all__ = [
    "ClientError",
    "NotRunning",
    "Refused",
    "NoUsableKey",
    "Unreadable",
    "AnswerEnded",
    "Unavailable",
]


class BrokerError(Exception):
    """A start-up or config failure. The message never carries a key."""


class NoConfigFile(BrokerError):
    """The config file is not there; a caller that has a default may go on without it."""


class ClientError(RuntimeError):
    """One client failure. `message` is the frozen stderr line, never a value."""

    exit_code: int = 1
    kind: str = "failed"

    def __init__(self, message: str, code: Optional[str] = None) -> None:
        super().__init__(message)
        self.message = message
        self.code = code


class NotRunning(ClientError):
    """The broker is not running, so the start command helps."""

    exit_code = 10
    kind = "not-running"


class Refused(ClientError):
    """The broker refused the request by code."""

    exit_code = 11
    kind = "refused"


class NoUsableKey(ClientError):
    """The broker holds no usable key for the service."""

    exit_code = 12
    kind = "no-usable-key"


class Unreadable(ClientError):
    """The answer could not be understood."""

    exit_code = 13
    kind = "unreadable"


class AnswerEnded(ClientError):
    """The broker ended the streamed answer with an error."""

    exit_code = 14
    kind = "answer-ended"


class Unavailable(ClientError):
    """The verb is not served on this platform in this release."""

    exit_code = 15
    kind = "unavailable"


# ------------------------- the CLI error-format helpers ----------------------

ERROR_FORMAT_FLAG = "--error-format"
ERROR_FORMAT_ENV = "KEYSTEWARD_ERROR_FORMAT"


def split_error_format(argv: List[str]) -> Optional[Tuple[List[str], bool]]:
    """The argv without the error-format flag, and whether the output is JSON.

    The option is leading only: it is recognised only at the very start of the
    argument list, before every other word, in either form, `--error-format X`
    or `--error-format=X`, and it may be repeated any number of times, with the
    last value winning. The first word that is not the option ends the scan;
    everything from there on is returned untouched, in order, even when it
    looks like the option, so a service, method, path or header value is never
    consumed. A value that is neither `json` nor `text`, or a missing value,
    makes the function return None, which is a usage error. With no leading
    flag the format comes from the environment: `KEYSTEWARD_ERROR_FORMAT=json`
    means JSON, anything else means the default text.
    """
    rest: List[str] = []
    use_json: Optional[bool] = None
    index = 0
    while index < len(argv):
        word = argv[index]
        if word == ERROR_FORMAT_FLAG:
            if index + 1 >= len(argv):
                return None
            value = argv[index + 1]
            index += 2
        elif word.startswith(ERROR_FORMAT_FLAG + "="):
            value = word[len(ERROR_FORMAT_FLAG) + 1 :]
            index += 1
        else:
            rest = argv[index:]
            break
        if value not in ("json", "text"):
            return None
        use_json = value == "json"
    if use_json is None:
        use_json = os.environ.get(ERROR_FORMAT_ENV) == "json"
    return rest, use_json


def say_failure(
    kind: str,
    exit_code: int,
    message: str,
    code: Optional[str] = None,
    *,
    use_json: bool = False,
) -> None:
    """One stderr line: the frozen text, or one JSON object when asked for."""
    if use_json:
        line = json.dumps(
            {
                "v": 1,
                "error": kind,
                "code": code,
                "exit": exit_code,
                "message": message,
            }
        )
    else:
        line = message
    print(line, file=sys.stderr)
