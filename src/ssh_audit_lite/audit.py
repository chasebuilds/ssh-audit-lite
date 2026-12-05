"""Run every check over a set of input files and collect the results."""

from __future__ import annotations

import datetime as dt
import os
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .checks import (
    check_authorized_keys,
    check_effective_sshd,
    check_known_hosts,
    check_match_weakening,
    check_ssh_config,
)
from .matching import Context
from .model import Finding, Issue, Severity
from .parser import ParsedConfig, parse_config
from .paths import PathDisplay
from .resolver import Effective, resolve
from .sshkeys import AuthorizedKey, KnownHost, parse_authorized_keys, parse_known_hosts

ANY_HOST = "unlisted.example.test"


@dataclass
class AuditRequest:
    sshd: Path | None = None
    ssh: Path | None = None
    authorized_keys: list[tuple[str, Path]] = field(default_factory=list)
    known_hosts: list[Path] = field(default_factory=list)
    contexts: list[Context] = field(default_factory=list)
    sysroot: Path | None = None
    now: dt.datetime | None = None

    def all_paths(self) -> list[Path]:
        out = [p for p in (self.sshd, self.ssh) if p]
        out += [p for _, p in self.authorized_keys] + list(self.known_hosts)
        return out

    @classmethod
    def from_dir(cls, directory: Path) -> AuditRequest:
        """Pick up sshd_config, ssh_config, known_hosts and authorized_keys/<user> from one folder."""
        req = cls()
        if (directory / "sshd_config").is_file():
            req.sshd = directory / "sshd_config"
        if (directory / "ssh_config").is_file():
            req.ssh = directory / "ssh_config"
        if (directory / "known_hosts").is_file():
            req.known_hosts.append(directory / "known_hosts")
        ak = directory / "authorized_keys"
        if ak.is_dir():
            for p in sorted(ak.iterdir(), key=lambda q: q.name):
                if p.is_file():
                    req.authorized_keys.append((p.name, p))
        elif ak.is_file():
            req.authorized_keys.append(("user", ak))
        return req


@dataclass
class AuditResult:
    inputs: list[str]
    findings: list[Finding]
    issues: list[Issue]
    sshd: ParsedConfig | None
    ssh: ParsedConfig | None
    sshd_effective: list[Effective]
    ssh_effective: list[Effective]
    keys: list[AuthorizedKey]
    known_hosts: list[KnownHost]
    version: str = __version__

    def counts(self) -> dict[str, int]:
        c = {s.label: 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            c[f.severity.label] += 1
        return c

    def all_files(self) -> list[str]:
        """Every file read, including Include targets, in first-seen order."""
        seen: list[str] = []
        for cfg in (self.sshd, self.ssh):
            for p in cfg.files if cfg else []:
                if p not in seen:
                    seen.append(p)
        for p in self.inputs:
            if p not in seen:
                seen.append(p)
        return seen

    def filtered(self, min_sev: Severity) -> AuditResult:
        return AuditResult(
            self.inputs, [f for f in self.findings if f.severity >= min_sev], self.issues, self.sshd, self.ssh,
            self.sshd_effective, self.ssh_effective, self.keys, self.known_hosts, self.version,
        )


def _display_for(paths: list[Path]) -> PathDisplay:
    resolved = [str(p.resolve()) for p in paths]
    if not resolved:
        return PathDisplay(None)
    try:
        common = Path(os.path.commonpath(resolved))
    except ValueError:  # different drives
        return PathDisplay(None)
    if len(resolved) == 1 or common.is_file():
        common = Path(resolved[0]).parent
    return PathDisplay(common)


def _merge(findings: list[Finding]) -> list[Finding]:
    merged: dict[tuple, Finding] = {}
    for f in findings:
        k = (f.rule_id, f.severity, f.source, f.message)
        if k in merged:
            prev = merged[k]
            if f.context and prev.context and f.context not in prev.context.split("; "):
                prev.context = f"{prev.context}; {f.context}"
        else:
            merged[k] = f
    return sorted(merged.values(), key=Finding.key)


def _is_server_context(c: Context) -> bool:
    """A context with only a host (and client-side fields) is for ssh_config, not sshd."""
    return c.label == "global" or any((c.user, c.address, c.groups, c.port, c.laddr, c.rdomain, c.invalid_user))


def run_audit(req: AuditRequest) -> AuditResult:
    display = _display_for(req.all_paths())
    now = req.now or dt.datetime.now()
    findings: list[Finding] = []
    issues: list[Issue] = []
    sshd_cfg = ssh_cfg = None
    sshd_eff: list[Effective] = []
    ssh_eff: list[Effective] = []

    if req.sshd:
        sshd_cfg = parse_config(req.sshd, "sshd", display, req.sysroot)
        issues += sshd_cfg.issues
        contexts = [c for c in req.contexts if _is_server_context(c)] or [Context(label="global")]
        for ctx in contexts:
            eff = resolve(sshd_cfg, ctx)
            sshd_eff.append(eff)
            findings += check_effective_sshd(eff, sshd_cfg.root)
        findings += check_match_weakening(sshd_cfg)

    if req.ssh:
        ssh_cfg = parse_config(req.ssh, "ssh", display, req.sysroot)
        issues += ssh_cfg.issues
        findings += check_ssh_config(ssh_cfg)
        host_ctxs = [c for c in req.contexts if c.host] or [Context(host=ANY_HOST, label="any other host")]
        ssh_eff = [resolve(ssh_cfg, c) for c in host_ctxs]

    keys: list[AuthorizedKey] = []
    for user, path in req.authorized_keys:
        shown = display.show(path)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            issues.append(Issue(f"cannot read {shown}: {exc.strerror or exc}", None, "error"))
            continue
        keys += parse_authorized_keys(text, user, shown)
    if keys:
        findings += check_authorized_keys(keys, now)

    hosts: list[KnownHost] = []
    for path in req.known_hosts:
        shown = display.show(path)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            issues.append(Issue(f"cannot read {shown}: {exc.strerror or exc}", None, "error"))
            continue
        entries = parse_known_hosts(text, shown)
        hosts += entries
        findings += check_known_hosts(entries)

    return AuditResult(
        inputs=[display.show(p) for p in req.all_paths()],
        findings=_merge(findings),
        issues=issues,
        sshd=sshd_cfg,
        ssh=ssh_cfg,
        sshd_effective=sshd_eff,
        ssh_effective=ssh_eff,
        keys=keys,
        known_hosts=hosts,
    )
