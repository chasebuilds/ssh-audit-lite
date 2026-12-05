"""Line tokenizer for sshd_config and ssh_config.

Follows the shape of OpenSSH's argv_split(): whitespace separates
arguments, double or single quotes group them, a backslash escapes a quote,
a backslash or a space, and an unquoted token that starts with `#` ends the
line (a trailing comment). The keyword may be separated from its arguments by
whitespace or by a single `=` with optional whitespace around it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_KEYWORD = re.compile(r"^([^\s=]+)\s*(?:=\s*|\s+|$)(.*)$", re.S)


class LexError(ValueError):
    pass


@dataclass
class Line:
    keyword: str  # as written
    args: list[str]


def split_args(text: str) -> list[str]:
    args: list[str] = []
    i, n = 0, len(text)
    while i < n:
        while i < n and text[i] in " \t":
            i += 1
        if i >= n:
            break
        if text[i] == "#":
            break
        buf: list[str] = []
        quote = None
        while i < n:
            c = text[i]
            if quote is None and c in " \t":
                break
            if c == "\\" and i + 1 < n and text[i + 1] in "\\\"' ":
                buf.append(text[i + 1])
                i += 2
                continue
            if quote is None and c in "\"'":
                quote = c
                i += 1
                continue
            if quote is not None and c == quote:
                quote = None
                i += 1
                continue
            buf.append(c)
            i += 1
        if quote is not None:
            raise LexError("unterminated quote")
        args.append("".join(buf))
    return args


def lex_line(raw: str) -> Line | None:
    """Return the keyword and arguments of one config line, or None for blanks and comments."""
    text = raw.strip().lstrip("﻿")
    if not text or text.startswith("#"):
        return None
    m = _KEYWORD.match(text)
    if not m:
        raise LexError("cannot read keyword")
    keyword, rest = m.group(1), m.group(2)
    if keyword.startswith(("\"", "'")):
        raise LexError("quoted keyword")
    return Line(keyword=keyword, args=split_args(rest))
