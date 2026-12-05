"""OpenSSH-style pattern matching.

* `wildcard()`: `*` matches any run of characters, `?` one character. No
  character classes (OpenSSH patterns have none).
* `match_pattern_list()`: comma-separated list with `!` negation. A negated
  hit wins and returns -1; otherwise any positive hit returns 1; else 0. A
  negated entry never produces a positive result by itself.
* `match_address_list()`: the same, but entries may be CIDR blocks.
"""

from __future__ import annotations

import ipaddress
import re
from functools import lru_cache


@lru_cache(maxsize=1024)
def _compile(pattern: str) -> re.Pattern[str]:
    out = []
    for ch in pattern:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
    return re.compile("".join(out), re.S)


def wildcard(text: str, pattern: str) -> bool:
    return _compile(pattern).fullmatch(text) is not None


def split_list(value: str | list[str]) -> list[str]:
    if isinstance(value, list):
        value = ",".join(value)
    return [p for p in value.split(",") if p != ""]


def match_pattern_list(text: str, patterns: str | list[str], *, fold_case: bool = False) -> int:
    if fold_case:
        text = text.lower()
    got = 0
    for raw in split_list(patterns):
        negated = raw.startswith("!")
        pat = raw[1:] if negated else raw
        if fold_case:
            pat = pat.lower()
        if wildcard(text, pat):
            if negated:
                return -1
            got = 1
    return got


class AddressError(ValueError):
    pass


def _addr_entry_matches(addr: ipaddress.IPv4Address | ipaddress.IPv6Address, text: str, entry: str) -> bool:
    if "/" in entry:
        try:
            net = ipaddress.ip_network(entry, strict=True)
        except ValueError as exc:
            raise AddressError(f"invalid CIDR {entry!r}: {exc}") from None
        return addr.version == net.version and addr in net
    return wildcard(text, entry)


def match_address_list(address: str, patterns: str | list[str]) -> int:
    """addr_match_list() semantics: negated hit -> -1, positive hit -> 1, else 0.

    A CIDR entry with host bits set (for example 10.0.0.1/8) is an error, as in
    OpenSSH, and raises AddressError.
    """
    try:
        addr = ipaddress.ip_address(address)
    except ValueError:
        raise AddressError(f"not an IP address: {address!r}") from None
    text = str(addr)
    got = 0
    for raw in split_list(patterns):
        negated = raw.startswith("!")
        entry = raw[1:] if negated else raw
        if _addr_entry_matches(addr, text, entry):
            if negated:
                return -1
            got = 1
    return got


def match_group_list(groups: list[str], patterns: str | list[str]) -> int:
    """Group criterion: any group that hits a negated pattern denies; any positive hit matches."""
    got = 0
    for g in groups:
        r = match_pattern_list(g, patterns)
        if r == -1:
            return -1
        if r == 1:
            got = 1
    return got


def is_wildcard_host(pattern: str) -> bool:
    return "*" in pattern or "?" in pattern
