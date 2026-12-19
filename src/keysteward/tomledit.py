"""Text edits of the config for the add command: append a name, add one table.

The standard library reads TOML and does not write it, and a rewrite would drop
the operator's comments, order and spacing, so the command edits the text. It
edits only the shapes the closed schema produces and the quickstart shows. Any
other shape is a `ShapeRefused`, never a guess: the config holds the trust root,
so a hand edit is better than a wrong automatic one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple


class ShapeRefused(Exception):
    """The text has a shape this editor will not edit; nothing was changed."""


HEADER = re.compile(r"\s*\[([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)\]\s*(?:#.*)?")
KEY_LINE = re.compile(r"(\s*)([A-Za-z0-9_-]+)\s*=\s*(.*)")
ELEMENT = re.compile(r"(\s*)(\"(?:[^\"\\]|\\.)*\"|'[^']*')\s*(,?)\s*(#.*)?")
INDENT = "    "


@dataclass(frozen=True)
class Statement:
    """A header or a key and its value, by line and column in the text."""

    kind: str  # "header" or "key"
    section: str  # the table the statement is in; "" before the first header
    name: str  # the header's name, or the key
    first: int
    last: int
    open: Tuple[int, int] = (-1, -1)  # the "[" of an array value
    close: Tuple[int, int] = (-1, -1)  # its matching "]"


def _split(text: str) -> Tuple[List[str], str]:
    """The lines without line ends, and the line end the text uses."""
    if "\r" in text:
        # Every carriage return pairs with a line feed and every line feed with one.
        if text.count("\r") != text.count("\r\n") or text.count("\n") != text.count(
            "\r\n"
        ):
            raise ShapeRefused("the file mixes line endings")
        return text.split("\r\n"), "\r\n"
    return text.split("\n"), "\n"


def _scan_value(
    lines: List[str], row: int, col: int
) -> Tuple[int, Tuple[int, int], Tuple[int, int]]:
    """The last row of the value that starts at (row, col), and its bracket places.

    Strings and comments are skipped; a value whose brackets are open at the end
    of a row goes on to the next. Multi-line strings are refused.
    """
    depth = 0
    open_at = close_at = (-1, -1)
    here = row
    start = col
    while here < len(lines):
        line = lines[here]
        i = start
        while i < len(line):
            char = line[i]
            if char == "#":
                break
            if char in "\"'":
                if line.startswith(char * 3, i):
                    raise ShapeRefused("the file has a multi-line string")
                end = i + 1
                while end < len(line):
                    if char == '"' and line[end] == "\\":
                        end += 2
                        continue
                    if line[end] == char:
                        break
                    end += 1
                if end >= len(line):
                    raise ShapeRefused("a string does not end on its line")
                i = end + 1
                continue
            if char in "[{":
                if depth == 0 and char == "[" and open_at == (-1, -1):
                    open_at = (here, i)
                depth += 1
            elif char in "]}":
                depth -= 1
                if depth == 0 and char == "]" and close_at == (-1, -1):
                    close_at = (here, i)
                if depth < 0:
                    raise ShapeRefused("brackets do not match")
            i += 1
        if depth == 0:
            return here, open_at, close_at
        here += 1
        start = 0
    raise ShapeRefused("an array does not end")


def parse(lines: Sequence[str]) -> List[Statement]:
    """Every header and key of the text, or `ShapeRefused` for a shape it will not place."""
    work = list(lines)
    found: List[Statement] = []
    section = ""
    row = 0
    while row < len(work):
        line = work[row]
        body = line.strip()
        if not body or body.startswith("#"):
            row += 1
            continue
        if body.startswith("[["):
            raise ShapeRefused("the file has an array of tables")
        if body.startswith("["):
            match = HEADER.fullmatch(line)
            if match is None:
                raise ShapeRefused(f"a table header it cannot place: line {row + 1}")
            section = match.group(1)
            found.append(Statement("header", section, section, row, row))
            row += 1
            continue
        key = KEY_LINE.fullmatch(line)
        if key is None:
            raise ShapeRefused(
                f"a line it cannot place (a dotted or quoted key?): line {row + 1}"
            )
        value_col = len(line) - len(key.group(3))
        last, opened, closed = _scan_value(work, row, value_col)
        found.append(Statement("key", section, key.group(2), row, last, opened, closed))
        row = last + 1
    return found


def _one_key(
    found: Sequence[Statement], section: str, name: str
) -> Optional[Statement]:
    hits = [
        s for s in found if s.kind == "key" and s.section == section and s.name == name
    ]
    if len(hits) > 1:
        raise ShapeRefused(f"{name} appears twice")
    return hits[0] if hits else None


def _refuse_inline_tables(found: Sequence[Statement], lines: Sequence[str]) -> None:
    """`proxy`, `sanctioned` and `limits` as keys of the top table are inline tables."""
    for stmt in found:
        if (
            stmt.kind == "key"
            and stmt.section == ""
            and stmt.name
            in (
                "proxy",
                "sanctioned",
            )
        ):
            raise ShapeRefused(f"{stmt.name} is an inline table")


def _quote(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _append_element(lines: List[str], stmt: Statement, name: str) -> None:
    (orow, ocol), (crow, ccol) = stmt.open, stmt.close
    if stmt.open == (-1, -1) or stmt.close == (-1, -1):
        raise ShapeRefused(f"{stmt.name} is not an array")
    quoted = _quote(name)
    if orow == crow:
        line = lines[orow]
        inner = line[ocol + 1 : ccol].rstrip()
        stripped = line[ocol + 1 : ccol].strip()
        if not stripped:
            lines[orow] = line[: ocol + 1] + quoted + line[ccol:]
        elif inner.endswith(","):
            lines[orow] = line[: ocol + 1] + inner + " " + quoted + line[ccol:]
        else:
            lines[orow] = line[: ocol + 1] + inner + ", " + quoted + line[ccol:]
        return
    rest = lines[orow][ocol + 1 :].strip()
    if rest and not rest.startswith("#"):
        raise ShapeRefused(f"{stmt.name} has an element on its opening line")
    if lines[crow][:ccol].strip():
        raise ShapeRefused(f"{stmt.name} has an element on its closing line")
    last_element = -1
    for row in range(orow + 1, crow):
        text = lines[row]
        if not text.strip() or text.strip().startswith("#"):
            continue
        if ELEMENT.fullmatch(text) is None:
            raise ShapeRefused(
                f"{stmt.name} has a line it cannot place: line {row + 1}"
            )
        last_element = row
    if last_element == -1:
        closing_indent = lines[crow][: len(lines[crow]) - len(lines[crow].lstrip())]
        lines.insert(orow + 1, closing_indent + INDENT + quoted + ",")
        return
    match = ELEMENT.fullmatch(lines[last_element])
    assert match is not None
    indent, token, comma, comment = match.groups()
    if not comma:
        tail = lines[last_element][len(indent) + len(token) :]
        lines[last_element] = indent + token + "," + tail
    lines.insert(last_element + 1, indent + quoted + ",")
    if not comma:
        lines[last_element + 1] = indent + quoted


def append_to_array(text: str, section: str, key: str, name: str) -> str:
    """The text with `name` added as the last element of the array `key` in `section`."""
    lines, eol = _split(text)
    found = parse(lines)
    _refuse_inline_tables(found, lines)
    stmt = _one_key(found, section, key)
    if stmt is None:
        raise ShapeRefused(
            f"there is no {key} list" + (f" in [{section}]" if section else "")
        )
    _append_element(lines, stmt, name)
    return eol.join(lines)


def add_get_services(text: str, name: str) -> str:
    """Add `name` to `get_services`, making the list after `services` when it is absent."""
    lines, eol = _split(text)
    found = parse(lines)
    _refuse_inline_tables(found, lines)
    stmt = _one_key(found, "", "get_services")
    if stmt is not None:
        _append_element(lines, stmt, name)
        return eol.join(lines)
    services = _one_key(found, "", "services")
    if services is None:
        raise ShapeRefused("there is no services list")
    lines.insert(services.last + 1, f"get_services = [{_quote(name)}]")
    return eol.join(lines)


def table_lines(name: str, fields: Sequence[Tuple[str, object]]) -> List[str]:
    """The lines of one `[proxy.<name>]` table, one `key = value` per field."""
    out = [f"[proxy.{name}]"]
    for key, value in fields:
        if isinstance(value, int):
            out.append(f"{key} = {value}")
        elif isinstance(value, (list, tuple)):
            out.append(f"{key} = [{', '.join(_quote(str(item)) for item in value)}]")
        else:
            out.append(f"{key} = {_quote(str(value))}")
    return out


def add_proxy_table(text: str, name: str, fields: Sequence[Tuple[str, object]]) -> str:
    """Add the table after the last proxy table, or at the end when there is none."""
    lines, eol = _split(text)
    found = parse(lines)
    _refuse_inline_tables(found, lines)
    after = len(lines) - 1
    while after >= 0 and not lines[after].strip():
        after -= 1
    proxy = [s for s in found if s.section == "proxy" or s.section.startswith("proxy.")]
    if proxy:
        after = max(s.last for s in proxy)
    block = ["", *table_lines(name, fields)]
    if after + 1 < len(lines) and lines[after + 1].strip():
        block.append("")
    lines[after + 1 : after + 1] = block
    return eol.join(lines)
