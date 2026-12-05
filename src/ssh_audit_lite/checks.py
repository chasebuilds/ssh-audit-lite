"""Rule implementations."""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import re
from collections import defaultdict

from .algorithms import ALGO_KEYWORDS, enabled_weak
from .keywords import defaults
from .model import Finding, Severity, Source
from .parser import Block, Directive, ParsedConfig
from .patterns import is_wildcard_host
from .resolver import Effective, Setting
from .rules import rule
from .sshkeys import (
    KNOWN_OPTIONS,
    AuthorizedKey,
    KnownHost,
    base_type,
    hash_host,
    parse_expiry,
)

# ------------------------------------------------------------------ helpers

_TIME_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_time(text: str) -> int | None:
    """sshd time format: 90, 2m, 1h30m. Returns seconds or None."""
    text = text.strip().lower()
    if not text:
        return None
    total = 0
    for num, unit in re.findall(r"(\d+)([smhdw]?)", text):
        total += int(num) * _TIME_UNITS[unit]
    if not re.fullmatch(r"(\d+[smhdw]?)+", text):
        return None
    return total


def _int(text: str | None) -> int | None:
    try:
        return int(text) if text is not None else None
    except ValueError:
        return None


def _src(setting: Setting, root: str) -> Source:
    return setting.sources[0] if setting.sources else Source(root, 0)


def _where(setting: Setting) -> str:
    return "" if setting.sources else " (upstream default)"


def _yes(v: str | None) -> bool:
    return v in ("yes", "true")


# Risk order of values per keyword, used for the Match-weakens check. Higher is weaker.
def risk(keyword: str, value: str) -> int | None:
    v = value.lower()
    if keyword == "permitrootlogin":
        return {"no": 0, "forced-commands-only": 1, "prohibit-password": 2, "without-password": 2, "yes": 3}.get(v)
    if keyword in ("passwordauthentication", "kbdinteractiveauthentication", "permitemptypasswords",
                   "x11forwarding", "allowagentforwarding", "hostbasedauthentication"):
        return 1 if _yes(v) else 0 if v in ("no", "false") else None
    if keyword == "allowtcpforwarding":
        return {"no": 0, "local": 1, "remote": 1, "yes": 2, "all": 2}.get(v)
    if keyword == "permittunnel":
        return {"no": 0, "point-to-point": 1, "ethernet": 1, "yes": 2}.get(v)
    if keyword == "gatewayports":
        return {"no": 0, "clientspecified": 1, "yes": 2}.get(v)
    if keyword == "disableforwarding":
        return 0 if _yes(v) else 1
    if keyword == "maxauthtries":
        return _int(v)
    if keyword == "clientaliveinterval":
        n = parse_time(v)
        return None if n is None else (10**9 if n == 0 else n)
    return None


WEAKEN_KEYWORDS = (
    "permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication", "permitemptypasswords",
    "x11forwarding", "allowagentforwarding", "allowtcpforwarding", "permittunnel", "gatewayports",
    "disableforwarding", "maxauthtries", "clientaliveinterval", "hostbasedauthentication",
)


def _f(rule_id: str, msg: str, src: Source | None, ctx: str | None = None, sev: Severity | None = None,
       evidence: str | None = None) -> Finding:
    return Finding(rule_id, sev if sev is not None else rule(rule_id).severity, msg, src, ctx, evidence)


# ------------------------------------------------------------------ sshd

def check_effective_sshd(eff: Effective, root: str) -> list[Finding]:
    out: list[Finding] = []
    s = eff.settings
    ctx = eff.context.name

    def emit(rule_id, keyword, msg, sev=None):
        st = s[keyword]
        out.append(_f(rule_id, msg + _where(st), _src(st, root), ctx, sev, f"{keyword} {st.value}"))

    prl = eff.get("permitrootlogin")
    if prl == "yes":
        emit("SSHD001", "permitrootlogin", "PermitRootLogin yes")
    elif prl in ("prohibit-password", "without-password"):
        emit("SSHD001", "permitrootlogin", f"PermitRootLogin {prl}: root may log in with a key", Severity.LOW)

    pw = _yes(eff.get("passwordauthentication"))
    kbd = _yes(eff.get("kbdinteractiveauthentication"))
    pam = _yes(eff.get("usepam"))
    if pw:
        emit("SSHD002", "passwordauthentication", "PasswordAuthentication yes")
    if kbd:
        emit("SSHD003", "kbdinteractiveauthentication",
             "KbdInteractiveAuthentication yes" + (" with UsePAM yes" if pam else ""),
             Severity.MEDIUM if pam else None)
    if _yes(eff.get("permitemptypasswords")):
        emit("SSHD004", "permitemptypasswords", "PermitEmptyPasswords yes",
             Severity.CRITICAL if pw or (kbd and pam) else None)
    if not pw and kbd and pam:
        emit("SSHD016", "kbdinteractiveauthentication",
             "PasswordAuthentication is no, but KbdInteractiveAuthentication and UsePAM are yes")

    algo_rules = {"kexalgorithms": "SSHD005", "ciphers": "SSHD006", "macs": "SSHD007"}
    for kw, table in ALGO_KEYWORDS.items():
        st = s.get(kw)
        if not st or not st.sources:
            continue
        weak = enabled_weak(st.args, table)
        if weak:
            rid = algo_rules.get(kw, "SSHD008")
            out.append(_f(rid, f"{st.written} enables {', '.join(weak)}", _src(st, root), ctx, None,
                          f"{kw} {st.value}"))

    fwd_off = _yes(eff.get("disableforwarding"))
    if not fwd_off:
        if _yes(eff.get("x11forwarding")):
            emit("SSHD009", "x11forwarding", "X11Forwarding yes")
        if _yes(eff.get("allowagentforwarding")):
            emit("SSHD010", "allowagentforwarding", "AllowAgentForwarding yes")
        tcp = eff.get("allowtcpforwarding")
        if tcp in ("yes", "all", "local", "remote"):
            emit("SSHD011", "allowtcpforwarding", f"AllowTcpForwarding {tcp}")
    tun = eff.get("permittunnel")
    if tun and tun != "no":
        emit("SSHD012", "permittunnel", f"PermitTunnel {tun}")
    gw = eff.get("gatewayports")
    if gw in ("yes", "clientspecified"):
        emit("SSHD013", "gatewayports", f"GatewayPorts {gw}")
    mat = _int(eff.get("maxauthtries"))
    if mat is not None and mat > 4:
        emit("SSHD014", "maxauthtries", f"MaxAuthTries {mat} (more than 4)")
    lgt = parse_time(eff.get("logingracetime") or "")
    if lgt is not None and (lgt == 0 or lgt > 60):
        emit("SSHD015", "logingracetime", "LoginGraceTime 0 (no limit)" if lgt == 0 else f"LoginGraceTime {lgt}s (over 60s)")
    cai = parse_time(eff.get("clientaliveinterval") or "")
    if cai is not None and (cai == 0 or cai > 900):
        emit("SSHD017", "clientaliveinterval",
             "ClientAliveInterval 0 (no idle timeout)" if cai == 0 else f"ClientAliveInterval {cai}s (over 900s)")
    if "allowusers" not in s and "allowgroups" not in s:
        out.append(_f("SSHD018", "neither AllowUsers nor AllowGroups is set", Source(root, 0), ctx))
    pue = eff.get("permituserenvironment")
    if pue and pue != "no":
        emit("SSHD019", "permituserenvironment", f"PermitUserEnvironment {s['permituserenvironment'].value}")
    if eff.get("strictmodes") == "no":
        emit("SSHD020", "strictmodes", "StrictModes no")
    return out


def _global_value(cfg: ParsedConfig, keyword: str) -> tuple[str | None, Source | None]:
    for d in cfg.directives:
        if d.block is None and d.keyword == keyword and d.allowed:
            return d.value, d.source
    dv = defaults("sshd").get(keyword)
    return dv, None


def check_match_weakening(cfg: ParsedConfig) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[int, str]] = set()
    for d in cfg.directives:
        if d.block is None or not d.allowed or (d.block.id, d.keyword) in seen:
            continue
        seen.add((d.block.id, d.keyword))  # first value in a block wins
        gval, gsrc = _global_value(cfg, d.keyword)
        where = f"global {gsrc}" if gsrc else "upstream default"
        if d.keyword in WEAKEN_KEYWORDS and gval is not None:
            r_block, r_glob = risk(d.keyword, d.value), risk(d.keyword, gval)
            if r_block is not None and r_glob is not None and r_block > r_glob:
                out.append(_f("SSHD021",
                              f"'{d.block.header}' sets {d.written} {d.value}, weaker than {gval} ({where})",
                              d.source, None, None, f"{d.keyword} {d.value}"))
        elif d.keyword in ALGO_KEYWORDS:
            table = ALGO_KEYWORDS[d.keyword]
            block_weak = set(enabled_weak(d.args, table))
            glob_weak = set(enabled_weak(gval.split(), table)) if gval and gsrc else set()
            extra = sorted(block_weak - glob_weak)
            if extra:
                out.append(_f("SSHD021", f"'{d.block.header}' enables {', '.join(extra)} via {d.written}",
                              d.source, None, None, f"{d.keyword} {d.value}"))
    return out


# ------------------------------------------------------------------ ssh

def _scope_is_wildcard(block: Block | None) -> bool:
    if block is None:
        return True
    for b in block.chain():
        if b.kind == "host":
            if not any(is_wildcard_host(p) for p in b.args if not p.startswith("!")):
                return False
        else:
            args = [a.lower() for a in b.args]
            if args == ["all"]:
                continue
            if "host" in args:
                i = args.index("host")
                if i + 1 < len(args) and any(is_wildcard_host(p) for p in b.args[i + 1].split(",") if not p.startswith("!")):
                    continue
            return False
    return True


def _scope(d: Directive) -> str:
    return "all hosts (global section)" if d.block is None else f"'{d.block.header}'"


def check_ssh_config(cfg: ParsedConfig) -> list[Finding]:
    out: list[Finding] = []
    for d in cfg.directives:
        v = d.value.lower()
        if d.keyword == "stricthostkeychecking" and v in ("no", "off", "false"):
            out.append(_f("SSHC001", f"StrictHostKeyChecking {d.value} for {_scope(d)}", d.source,
                          evidence=f"{d.keyword} {d.value}"))
        elif d.keyword in ("userknownhostsfile", "globalknownhostsfile") and any(
                a.lower() in ("/dev/null", "none", "nul") for a in d.args):
            out.append(_f("SSHC002", f"{d.written} {d.value} for {_scope(d)}", d.source,
                          evidence=f"{d.keyword} {d.value}"))
        elif d.keyword == "forwardagent" and v not in ("no", "false") and _scope_is_wildcard(d.block):
            out.append(_f("SSHC003", f"ForwardAgent {d.value} for {_scope(d)}", d.source,
                          evidence=f"{d.keyword} {d.value}"))
        elif d.keyword in ALGO_KEYWORDS:
            weak = enabled_weak(d.args, ALGO_KEYWORDS[d.keyword])
            if weak:
                out.append(_f("SSHC004", f"{d.written} enables {', '.join(weak)} for {_scope(d)}", d.source,
                              evidence=f"{d.keyword} {d.value}"))
    return out


# ------------------------------------------------------------------ keys

def _weak(info) -> str | None:
    if info is None:
        return None
    t = base_type(info.keytype)
    if t == "ssh-dss":
        return f"DSA {info.bits}-bit key"
    if t == "ssh-rsa" and info.bits < 2048:
        return f"RSA {info.bits}-bit key (under 2048)"
    return None


def check_authorized_keys(keys: list[AuthorizedKey], now: dt.datetime) -> list[Finding]:
    out: list[Finding] = []
    by_fp: dict[str, list[AuthorizedKey]] = defaultdict(list)
    by_comment: dict[tuple[str, str], set[str]] = defaultdict(set)
    for k in keys:
        if k.error:
            out.append(_f("AK008", f"{k.user}: {k.error}", k.source))
            continue
        label = f"{k.user}: {k.info.family} {k.info.bits}"
        w = _weak(k.info)
        if w:
            out.append(_f("AK001", f"{k.user}: {w}", k.source, evidence=k.info.fingerprint))
        for name, _ in k.options:
            if name not in KNOWN_OPTIONS:
                out.append(_f("AK009", f"{k.user}: unknown option {name!r}", k.source))
        if not k.has("from"):
            out.append(_f("AK002", f"{label} key has no from= restriction", k.source, evidence=k.info.fingerprint))
        if k.has("environment"):
            out.append(_f("AK005", f"{k.user}: environment={k.option('environment')!r}", k.source))
        for opt in ("permitopen", "permitlisten"):
            val = k.option(opt)
            if val is not None and _wide_forward(val):
                out.append(_f("AK006", f'{k.user}: {opt}="{val}"', k.source))
        exp = k.option("expiry-time")
        if exp is not None:
            when = parse_expiry(exp)
            if when is None:
                out.append(_f("AK008", f"{k.user}: cannot read expiry-time {exp!r}", k.source))
            elif when < now:
                out.append(_f("AK007", f"{k.user}: key expired {when:%Y-%m-%d}", k.source))
        if not k.comment:
            out.append(_f("AK004", f"{label} key has no comment", k.source, evidence=k.info.fingerprint))
        else:
            by_comment[(k.user, k.comment)].add(k.info.fingerprint)
        by_fp[k.info.fingerprint].append(k)
    for fp, group in by_fp.items():
        if len(group) < 2:
            continue
        users = sorted({k.user for k in group})
        sev = Severity.MEDIUM if len(users) > 1 else Severity.LOW
        where = ", ".join(f"{k.source}" for k in group)
        for k in group[1:]:
            msg = (f"key shared by users {', '.join(users)} ({where})" if len(users) > 1
                   else f"{k.user}: key repeated in the same file ({where})")
            out.append(_f("AK003", msg, k.source, sev=sev, evidence=fp))
    for (user, comment), fps in by_comment.items():
        if len(fps) > 1:
            first = next(k for k in keys if k.user == user and k.comment == comment and not k.error)
            out.append(_f("AK004", f"{user}: comment {comment!r} is used on {len(fps)} different keys", first.source))
    return out


def _wide_forward(val: str) -> bool:
    """True if any entry allows any host (`*`, `any`, or `*:port`)."""
    for item in val.split(","):
        item = item.strip()
        host, sep, _port = item.rpartition(":")
        if item in ("*", "any") or (sep and host in ("*", "any")):
            return True
    return False

def check_known_hosts(entries: list[KnownHost]) -> list[Finding]:
    out: list[Finding] = []
    plain_names: set[str] = set()
    for e in entries:
        if e.error:
            out.append(_f("KH007", e.error, e.source))
            continue
        for h in e.hosts:
            if not h.startswith("|1|"):
                plain_names.add(h.lstrip("!").lower())
    normal = [e for e in entries if not e.error and e.marker is None]
    unhashed = [e for e in normal if not e.hashed]
    if unhashed:
        out.append(_f("KH001", f"{len(unhashed)} of {len(normal)} host entries store names in clear text",
                      unhashed[0].source))

    def names(e: KnownHost) -> set[str]:
        """Host names of an entry; hashed names are resolved against plain names in the file."""
        got = set()
        for h in e.hosts:
            if h.startswith("!"):
                continue
            if not h.startswith("|1|"):
                got.add(h.lower())
                continue
            try:
                salt = base64.b64decode(h.split("|")[2], validate=True)
            except (IndexError, binascii.Error, ValueError):
                got.add(h)
                continue
            hits = {c for c in plain_names if hash_host(c, salt) == h}
            got |= hits or {h}
        return got
    trusted: dict[tuple[str, str], list[KnownHost]] = defaultdict(list)
    revoked_fps: dict[str, KnownHost] = {}
    for e in entries:
        if e.error:
            continue
        w = _weak(e.info)
        if w:
            out.append(_f("KH006", f"{', '.join(_shown(e))}: {w}", e.source, evidence=e.info.fingerprint))
        if e.marker == "@revoked":
            revoked_fps[e.info.fingerprint] = e
            continue
        if e.marker == "@cert-authority":
            if any(h == "*" for h in e.hosts):
                out.append(_f("KH004", "@cert-authority for '*'", e.source, evidence=e.info.fingerprint))
            continue
        for n in names(e):
            trusted[(n, base_type(e.keytype))].append(e)
    # One finding per pair of lines, listing every host name the pair shares.
    dups: dict[tuple, list[str]] = defaultdict(list)
    conflicts: dict[tuple, list[str]] = defaultdict(list)
    for (host, ktype), group in trusted.items():
        shown = "(hashed entry)" if host.startswith("|1|") else host
        first = group[0]
        for e in group[1:]:
            same = [x for x in group if x.info.fingerprint == e.info.fingerprint]
            if e is not same[0]:
                dups[(e.source, same[0].source, ktype, e.info.fingerprint)].append(shown)
            elif e.info.fingerprint != first.info.fingerprint:
                conflicts[(e.source, first.source, ktype, e.info.fingerprint)].append(shown)
    for (src, other, ktype, fp), hosts in dups.items():
        out.append(_f("KH002", f"{', '.join(hosts)} {ktype} repeated (first at {other})", src, evidence=fp))
    for (src, other, ktype, fp), hosts in conflicts.items():
        out.append(_f("KH003", f"{', '.join(hosts)}: two different {ktype} keys (other at {other})", src, evidence=fp))
    for fp, rev in revoked_fps.items():
        for e in entries:
            if not e.error and e.marker != "@revoked" and e.info.fingerprint == fp:
                out.append(_f("KH005", f"key revoked at {rev.source} is trusted here", e.source, evidence=fp))
    return out


def _shown(e: KnownHost) -> list[str]:
    return ["(hashed)" if h.startswith("|1|") else h for h in e.hosts]
