"""Path helpers that behave the same on Windows and POSIX.

Two jobs:
* decide whether a path string from a config file is absolute, judged by both
  Windows and POSIX rules (a config written for Linux and read on Windows must
  still count `/etc/ssh/x.conf` as absolute);
* turn real filesystem paths into display paths that never leak the
  absolute location of the files on the machine running the audit.
"""

from __future__ import annotations

from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath, PureWindowsPath


def is_absolute_any(text: str) -> bool:
    """True if `text` is absolute under POSIX or Windows rules (or starts with ~)."""
    if text.startswith("~"):
        return True
    return PurePosixPath(text).is_absolute() or PureWindowsPath(text).is_absolute() or PureWindowsPath(text).anchor != ""


def strip_anchor(text: str) -> list[str]:
    """Components of an absolute path with its root, drive or `~` removed."""
    if text.startswith("~"):
        text = text[1:]
    win = PureWindowsPath(text)
    parts = [p for p in win.parts if p not in (win.anchor, "")]
    return [p for p in parts if p not in ("\\", "/")]


class PathDisplay:
    """Maps real paths to stable, relative display strings."""

    def __init__(self, base: Path | None = None):
        self.base = base.resolve() if base else None
        self._cache: dict[Path, str] = {}

    def show(self, path: Path) -> str:
        real = path.resolve()
        if real in self._cache:
            return self._cache[real]
        shown = None
        if self.base is not None:
            try:
                shown = real.relative_to(self.base).as_posix()
            except ValueError:
                shown = None
        if not shown or shown == ".":
            shown = real.name
        self._cache[real] = shown
        return shown


def _has_magic(part: str) -> bool:
    return any(c in part for c in "*?[")


def glob_sorted(base: Path, components: list[str]) -> list[Path]:
    """Expand a glob made of path components below `base`.

    Matching is case-sensitive on every OS and results are sorted by
    name, so the same tree gives the same list on Windows and Linux. Like
    glob(3), a wildcard does not match a leading dot unless the pattern
    component itself starts with a dot.
    """
    current = [base]
    for part in components:
        nxt: list[Path] = []
        for d in current:
            if part in (".", ""):
                nxt.append(d)
                continue
            if part == "..":
                nxt.append(d.parent)
                continue
            if not _has_magic(part):
                cand = d / part
                if cand.exists() and _exact_case(d, part):
                    nxt.append(cand)
                continue
            if not d.is_dir():
                continue
            names = sorted(e.name for e in d.iterdir())
            for name in names:
                if name.startswith(".") and not part.startswith("."):
                    continue
                if fnmatchcase(name, part):
                    nxt.append(d / name)
        current = nxt
    return sorted(set(current), key=lambda p: p.as_posix())


def _exact_case(directory: Path, name: str) -> bool:
    """On case-insensitive filesystems, require the stored name to match exactly."""
    try:
        return name in {e.name for e in directory.iterdir()}
    except OSError:
        return False
