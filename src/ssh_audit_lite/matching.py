"""Evaluate Match (sshd and ssh) and Host (ssh) blocks against a connection context."""

from __future__ import annotations

from dataclasses import dataclass, field

from .parser import Block
from .patterns import AddressError, match_address_list, match_group_list, match_pattern_list


@dataclass
class Context:
    """A connection to evaluate, like the `-C` argument of `sshd -T`."""

    user: str | None = None
    groups: list[str] = field(default_factory=list)
    address: str | None = None
    host: str | None = None
    port: int | None = None  # local port the client connected to (sshd) or remote port (ssh)
    laddr: str | None = None
    rdomain: str | None = None
    local_user: str | None = None
    original_host: str | None = None
    invalid_user: bool = False
    label: str | None = None

    @property
    def name(self) -> str:
        if self.label:
            return self.label
        parts = []
        for k in ("user", "address", "host", "port", "laddr", "rdomain", "local_user"):
            v = getattr(self, k)
            if v not in (None, ""):
                parts.append(f"{k}={v}")
        if self.groups:
            parts.append("groups=" + "+".join(self.groups))
        return ",".join(parts) or "global"

    @classmethod
    def parse(cls, spec: str) -> Context:
        """Parse `user=alice,groups=wheel+dev,addr=203.0.113.9,port=22,host=x.example.com`."""
        ctx = cls()
        if spec.strip() in ("", "global"):
            ctx.label = "global"
            return ctx
        for item in spec.split(","):
            if not item.strip():
                continue
            if "=" not in item:
                raise ValueError(f"context item {item!r} is not key=value")
            k, v = (s.strip() for s in item.split("=", 1))
            k = k.lower()
            if k == "user":
                ctx.user = v
            elif k in ("group", "groups"):
                ctx.groups = [g for g in v.replace("+", " ").split() if g]
            elif k in ("addr", "address"):
                ctx.address = v
            elif k == "host":
                ctx.host = v
            elif k in ("port", "lport"):
                try:
                    ctx.port = int(v)
                except ValueError:
                    raise ValueError(f"port must be a number: {v!r}") from None
            elif k == "laddr":
                ctx.laddr = v
            elif k == "rdomain":
                ctx.rdomain = v
            elif k in ("localuser", "local_user"):
                ctx.local_user = v
            elif k in ("originalhost", "original_host"):
                ctx.original_host = v
            elif k in ("invalid-user", "invalid_user"):
                ctx.invalid_user = v.lower() in ("1", "yes", "true")
            elif k == "label":
                ctx.label = v
            else:
                raise ValueError(f"unknown context key {k!r}")
        return ctx


@dataclass
class MatchResult:
    matched: bool
    notes: list[str] = field(default_factory=list)


_SSHD_FIELDS = {
    "user": "user",
    "host": "host",
    "address": "address",
    "localaddress": "laddr",
    "localport": "port",
    "rdomain": "rdomain",
}


def _criteria_pairs(args: list[str], singles: set[str]) -> list[tuple[str, str | None]]:
    out: list[tuple[str, str | None]] = []
    i = 0
    while i < len(args):
        tok = args[i]
        bare = tok.lstrip("!").lower()
        if "=" in tok and not tok.startswith("!"):
            k, v = tok.split("=", 1)
            out.append((k, v))
            i += 1
        elif bare in singles:
            out.append((tok, None))
            i += 1
        else:
            out.append((tok, args[i + 1] if i + 1 < len(args) else None))
            i += 2
    return out


def eval_sshd_match(block: Block, ctx: Context) -> MatchResult:
    res = MatchResult(True)
    pairs = _criteria_pairs(block.args, {"all", "invalid-user"})
    for name, value in pairs:
        crit = name.lower()
        if crit == "all":
            if len(pairs) != 1:
                res.notes.append("'all' must appear alone")
                return MatchResult(False, res.notes)
            continue
        if crit == "invalid-user":
            if not ctx.invalid_user:
                res.matched = False
            continue
        if value is None:
            res.notes.append(f"criterion {name!r} has no value")
            return MatchResult(False, res.notes)
        if crit == "group":
            if ctx.user is None:
                res.notes.append("context has no user for Group")
                res.matched = False
            elif match_group_list(ctx.groups, value) != 1:
                res.matched = False
            continue
        if crit == "version":
            res.notes.append("Version criterion is not evaluated")
            res.matched = False
            continue
        field_name = _SSHD_FIELDS.get(crit)
        if field_name is None:
            res.notes.append(f"unknown Match criterion {name!r}")
            return MatchResult(False, res.notes)
        actual = getattr(ctx, field_name)
        if actual is None:
            res.notes.append(f"context has no {field_name} for {name}")
            res.matched = False
            continue
        if crit in ("address", "localaddress"):
            try:
                hit = match_address_list(str(actual), value)
            except AddressError as exc:
                res.notes.append(str(exc))
                return MatchResult(False, res.notes)
        else:
            hit = match_pattern_list(str(actual), value, fold_case=(crit == "host"))
        if hit != 1:
            res.matched = False
    return res


def eval_ssh_match(block: Block, ctx: Context) -> MatchResult:
    res = MatchResult(True)
    pairs = _criteria_pairs(block.args, {"all", "canonical", "final"})
    for name, value in pairs:
        negate = name.startswith("!")
        crit = name.lstrip("!").lower()
        if crit == "all":
            hit = True
        elif crit in ("canonical", "final", "exec", "localnetwork", "tagged", "command", "version", "sessiontype"):
            res.notes.append(f"'{crit}' is not evaluated offline; block treated as not matching")
            return MatchResult(False, res.notes)
        elif value is None:
            res.notes.append(f"criterion {name!r} has no value")
            return MatchResult(False, res.notes)
        else:
            actual = {
                "host": ctx.host,
                "originalhost": ctx.original_host or ctx.host,
                "user": ctx.user,
                "localuser": ctx.local_user,
            }.get(crit, KeyError)
            if actual is KeyError:
                res.notes.append(f"unknown Match criterion {name!r}")
                return MatchResult(False, res.notes)
            if actual is None:
                res.notes.append(f"context has no value for {crit}")
                return MatchResult(False, res.notes)
            hit = match_pattern_list(actual, value, fold_case=crit in ("host", "originalhost")) == 1
        if hit == negate:
            res.matched = False
    return res


def eval_host(block: Block, ctx: Context) -> MatchResult:
    """ssh_config Host: any positive pattern hit, and no negated hit."""
    if ctx.host is None:
        return MatchResult(False, ["context has no host"])
    host = ctx.host.lower()
    got = False
    for pat in block.args:
        negated = pat.startswith("!")
        r = match_pattern_list(host, pat[1:] if negated else pat, fold_case=True)
        if r == 1 and negated:
            return MatchResult(False)
        if r == 1:
            got = True
    return MatchResult(got)


def eval_block(block: Block, ctx: Context, kind: str) -> MatchResult:
    notes: list[str] = []
    for b in block.chain():
        if b.kind == "host":
            r = eval_host(b, ctx)
        elif kind == "sshd":
            r = eval_sshd_match(b, ctx)
        else:
            r = eval_ssh_match(b, ctx)
        notes.extend(r.notes)
        if not r.matched:
            return MatchResult(False, notes)
    return MatchResult(True, notes)
