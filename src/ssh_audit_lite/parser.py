"""Parser for sshd_config and ssh_config with Include, Match and Host blocks.

Model used for Include (documented in the README):
* Relative Include paths resolve against the directory of the top-level
  config file, which stands in for /etc/ssh (sshd) or ~/.ssh (ssh).
* Absolute Include paths (POSIX or Windows style, or ~) are only followed
  when a `sysroot` is given; they are then re-rooted under it. Without one
  they are reported and skipped, so the tool never reads real system files.
* Globs are expanded case-sensitively and sorted, the same on every OS.
* An Include inside a Match/Host block is conditional: everything it pulls in
  sits under that block. A Match/Host inside the included file starts a nested
  block that ends with that file.
* Depth limit 16 (as sshd's SERVCONF_MAX_DEPTH). Cycles are reported
  explicitly instead of only hitting the depth limit.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .keywords import SERVER_MATCH_ALLOWED, canonical
from .lexer import LexError, lex_line
from .model import Issue, Source
from .paths import PathDisplay, glob_sorted, is_absolute_any, strip_anchor

MAX_INCLUDE_DEPTH = 16


@dataclass(eq=False)
class Block:
    id: int
    kind: str  # "match" or "host"
    args: list[str]
    source: Source
    parent: Block | None = None

    @property
    def header(self) -> str:
        return f"{'Match' if self.kind == 'match' else 'Host'} {' '.join(self.args)}".rstrip()

    def chain(self) -> list[Block]:
        out, b = [], self
        while b is not None:
            out.append(b)
            b = b.parent
        return list(reversed(out))


@dataclass
class Directive:
    keyword: str  # canonical, lower case
    written: str
    args: list[str]
    source: Source
    block: Block | None
    index: int
    allowed: bool = True

    @property
    def value(self) -> str:
        return " ".join(self.args)


@dataclass
class ParsedConfig:
    kind: str  # "sshd" or "ssh"
    root: str
    directives: list[Directive] = field(default_factory=list)
    blocks: list[Block] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    files: list[str] = field(default_factory=list)


class _Parser:
    def __init__(self, kind: str, root: Path, display: PathDisplay, sysroot: Path | None):
        self.kind = kind
        self.root = root
        self.config_dir = root.parent
        self.display = display
        self.sysroot = sysroot
        self.cfg = ParsedConfig(kind=kind, root=display.show(root))

    def run(self) -> ParsedConfig:
        self._file(self.root, depth=0, stack=[], outer=None)
        return self.cfg

    def _issue(self, msg: str, src: Source | None, level: str = "warning") -> None:
        self.cfg.issues.append(Issue(msg, src, level))

    def _file(self, path: Path, depth: int, stack: list[Path], outer: Block | None) -> None:
        shown = self.display.show(path)
        try:
            data = path.read_bytes()
        except OSError as exc:
            self._issue(f"cannot read {shown}: {exc.strerror or exc}", None, "error")
            return
        self.cfg.files.append(shown)
        text = data.decode("utf-8", errors="replace")
        current = outer
        stack = [*stack, path.resolve()]
        for lineno, raw in enumerate(text.splitlines(), start=1):
            src = Source(shown, lineno)
            try:
                line = lex_line(raw)
            except LexError as exc:
                self._issue(f"{exc}; line skipped", src, "error")
                continue
            if line is None:
                continue
            kw = canonical(line.keyword, self.kind)
            if kw == "match" or (kw == "host" and self.kind == "ssh"):
                if not line.args:
                    self._issue(f"{line.keyword} with no criteria", src, "error")
                block = Block(id=len(self.cfg.blocks), kind=kw, args=line.args, source=src, parent=outer)
                self.cfg.blocks.append(block)
                current = block
                continue
            if kw == "include":
                self._include(line.args, src, depth, stack, current)
                continue
            allowed = True
            if self.kind == "sshd" and current is not None and kw not in SERVER_MATCH_ALLOWED:
                allowed = False
                self._issue(f"{line.keyword} is not allowed inside a Match block (sshd refuses to start)", src, "error")
            if not line.args:
                self._issue(f"{line.keyword} has no value", src)
            self.cfg.directives.append(
                Directive(kw, line.keyword, line.args, src, current, len(self.cfg.directives), allowed)
            )

    def _include(self, args: list[str], src: Source, depth: int, stack: list[Path], current: Block | None) -> None:
        if not args:
            self._issue("Include with no path", src, "error")
        for arg in args:
            if is_absolute_any(arg):
                if self.sysroot is None:
                    self._issue(f"absolute Include {arg!r} not followed (pass --sysroot to map it)", src)
                    continue
                base, comps = self.sysroot, strip_anchor(arg)
            else:
                base, comps = self.config_dir, [c for c in arg.replace("\\", "/").split("/")]
            matches = [m for m in glob_sorted(base, comps) if m.is_file()]
            if not matches:
                self._issue(f"Include {arg!r} matched no files", src, "info")
                continue
            for m in matches:
                if m.resolve() in stack:
                    self._issue(f"Include cycle: {self.display.show(m)} is already being read", src, "error")
                    continue
                if depth + 1 > MAX_INCLUDE_DEPTH:
                    self._issue(f"Include depth over {MAX_INCLUDE_DEPTH}; {self.display.show(m)} skipped", src, "error")
                    continue
                self._file(m, depth + 1, stack, current)


def parse_config(
    path: Path,
    kind: str,
    display: PathDisplay | None = None,
    sysroot: Path | None = None,
) -> ParsedConfig:
    if kind not in ("sshd", "ssh"):
        raise ValueError("kind must be 'sshd' or 'ssh'")
    display = display or PathDisplay(path.parent)
    return _Parser(kind, path, display, sysroot).run()


def parse_text(text: str, kind: str, tmp_dir: Path, name: str = "config") -> ParsedConfig:
    """Convenience for tests: write `text` under `tmp_dir` and parse it."""
    p = tmp_dir / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return parse_config(p, kind)
