"""Effective-config resolver with per-setting provenance.

sshd (like `sshd -T -C ...`): lines before the first Match form the global
tier; satisfied Match blocks form the match tier. Within a tier the first
value wins; a value from a satisfied Match block overrides the global one.
Accumulating keywords (AllowUsers, Port, ...) collect every line of the
winning tier.

ssh: every line whose Host/Match chain is satisfied is read in file order and
the first value wins, so general defaults belong at the end of the file.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .keywords import accumulates, defaults
from .matching import Context, eval_block
from .model import Source
from .parser import Block, Directive, ParsedConfig


@dataclass
class Setting:
    keyword: str
    args: list[str]
    sources: list[Source]
    origin: str  # "default", "global", "match", "host"
    ignored: list[Source] = field(default_factory=list)
    block: Block | None = None
    written: str = ""

    @property
    def value(self) -> str:
        return " ".join(self.args)

    @property
    def provenance(self) -> str:
        if self.origin == "default":
            return "default"
        return ", ".join(str(s) for s in self.sources)

    def to_dict(self) -> dict:
        return {
            "value": self.value,
            "origin": self.origin,
            "set_by": [str(s) for s in self.sources],
            "ignored": [str(s) for s in self.ignored],
            "block": self.block.header if self.block else None,
        }


@dataclass
class Effective:
    kind: str
    context: Context
    settings: dict[str, Setting]
    matched_blocks: list[Block]
    notes: list[str]

    def get(self, keyword: str) -> str | None:
        s = self.settings.get(keyword)
        return s.value.lower() if s else None

    def args(self, keyword: str) -> list[str]:
        s = self.settings.get(keyword)
        return s.args if s else []

    def to_dict(self) -> dict:
        return {
            "context": self.context.name,
            "matched_blocks": [f"{b.header} ({b.source})" for b in self.matched_blocks],
            "notes": self.notes,
            "settings": {k: self.settings[k].to_dict() for k in sorted(self.settings)},
        }


def _collect(directives: list[Directive], kind: str, origin_of) -> dict[str, Setting]:
    out: dict[str, Setting] = {}
    for d in directives:
        if not d.allowed:
            continue
        cur = out.get(d.keyword)
        if cur is None:
            out[d.keyword] = Setting(d.keyword, list(d.args), [d.source], origin_of(d), block=d.block, written=d.written)
        elif accumulates(d.keyword, kind):
            cur.args.extend(d.args)
            cur.sources.append(d.source)
        else:
            cur.ignored.append(d.source)
    return out


def resolve(cfg: ParsedConfig, ctx: Context) -> Effective:
    notes: list[str] = []
    cache: dict[int, bool] = {}
    matched: list[Block] = []

    def ok(block: Block | None) -> bool:
        if block is None:
            return True
        if block.id not in cache:
            r = eval_block(block, ctx, cfg.kind)
            cache[block.id] = r.matched
            for n in r.notes:
                note = f"{block.header} ({block.source}): {n}"
                if note not in notes:
                    notes.append(note)
            if r.matched:
                matched.append(block)
        return cache[block.id]

    for b in cfg.blocks:
        ok(b)

    if cfg.kind == "sshd":
        glob = _collect([d for d in cfg.directives if d.block is None], "sshd", lambda d: "global")
        mtier = _collect([d for d in cfg.directives if d.block is not None and ok(d.block)], "sshd", lambda d: "match")
        settings = dict(glob)
        for k, s in mtier.items():
            if k in settings:
                s.ignored = settings[k].sources + settings[k].ignored + s.ignored
            settings[k] = s
    else:
        live = [d for d in cfg.directives if ok(d.block)]
        settings = _collect(live, "ssh", lambda d: "global" if d.block is None else d.block.kind)

    for k, v in defaults(cfg.kind).items():
        if k not in settings:
            settings[k] = Setting(k, v.split(), [], "default", written=k)
    matched.sort(key=lambda b: b.id)
    return Effective(cfg.kind, ctx, settings, matched, notes)
