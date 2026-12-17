"""What the log may say of a failed `op` call, as words from a closed set.

`op`'s error text is not trusted to hold no key value, and a hostile or damaged
`op` could write anything. So the text is never copied. Each word of it is kept
only when it is a word of `op`'s own messages (`OP_WORDS`), a name the config
holds, or a reference built from those, and is not a value `op` handed back on its
output. Every other word becomes `?`. What reaches the log is therefore built only
from a fixed word list and the operator's own config names. The one case it does
not cover is a value that is a listed word, a config name or a part of one (so no
longer than the longest of them) and that `op` did not return on its output; the
keys this broker serves are far longer.
"""

from __future__ import annotations

import re
from typing import List, Set

from keysteward.config import Config

KEY_FIELD = "credential"
# How much of the error is looked at, and how much of it is shown.
READ_BYTES = 4096
SHOWN_CHARS = 300

OP_WORDS = frozenset(
    """
    1password a account accounts again an and app are as at authenticate authorization
    available be been before by can cannot cli client configured connect
    connection could couldn't currently denied desktop dismissed does doesn't
    domain empty error exist exists expired failed field filter for forbidden
    found from has have help in initializing instructions integrate invalid is
    isn't it item its limited locked make many missing more multiple named
    name names network no not of on one or password permission please prompt rate read
    reference refused request requests resolve run running secret service
    session sign signed signin specify sure than that the this timeout timed to
    too try turned unable unavailable unlock up use using uuid value vault was
    with you
    """.split()
)

# The time `op` puts at the start of a line; the log line has its own.
_OP_TIME = re.compile(r"\d{4}/\d\d/\d\d|\d\d:\d\d:\d\d")
_EDGE = "\"'`()[]<>,.:;!"


# Two separate passes: a single alternation would let the first form eat the start
# of a piece the second form should have taken whole.
_PIECE_FORMS = (
    re.compile(r"[A-Za-z0-9]+"),
    re.compile(r"[A-Za-z0-9_.@'-]+"),
)


def _value_words(config: Config, stdout: bytes) -> Set[str]:
    """Every piece of what `op` returned as a value, lower-cased.

    The only text taken as a label is a configured service name and `=` at the
    start of a line; everything else on every line is value, whatever it holds
    (an `=`, a quote, a bracket, a comma, a line break in the middle). A piece is a
    white-space word, that word without edge marks, and each run of letters and
    digits, or of those with `_ . @ -`, inside it, so a value inside a quoted,
    comma-joined or URL-shaped text is still caught. All of the output is read.
    """
    words: Set[str] = set()
    for line in stdout.decode("ascii", "replace").splitlines():
        for name in config.services:
            if line.startswith(f"{name}="):
                line = line[len(name) + 1 :]
                break
        for word in line.split():
            words.add(word.lower())
            words.add(word.strip(_EDGE).lower())
            for form in _PIECE_FORMS:
                words.update(piece.lower() for piece in form.findall(word))
    words.discard("")
    return words


def describe(config: Config, stderr: bytes, stdout: bytes) -> str:
    """`op`'s error as allowed words, with `?` for the rest, cut to a bounded length.

    A word that is also a word of a value `op` returned on `stdout` is never
    shown, whatever list it is on, and the comparison ignores case.
    """
    names = [
        name
        for name in (*config.services, config.vault, config.account or "")
        if name and name.isascii() and name.isprintable()
    ]
    shown = set(names)
    if config.vault in shown:
        shown |= {
            f"op://{config.vault}/{name}/{KEY_FIELD}"
            for name in config.services
            if name in shown
        }
    refused = _value_words(config, stdout)
    words: List[str] = []
    for raw in stderr[:READ_BYTES].decode("ascii", "replace").split():
        word = raw.strip(_EDGE)
        if not word or _OP_TIME.fullmatch(word):
            continue
        if word.lower() in refused or raw.lower() in refused:
            kept = "?"
        elif word in shown:
            kept = word
        elif word.lower() in OP_WORDS:
            kept = word.lower()
        else:
            kept = "?"
        if kept != "?" or not words or words[-1] != "?":
            words.append(kept)
    text = " ".join(words)
    if len(text) > SHOWN_CHARS:
        text = text[: SHOWN_CHARS - len(" ...")].rsplit(" ", 1)[0] + " ..."
    return text
