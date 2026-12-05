"""Command line interface."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

from . import __version__
from .audit import ANY_HOST, AuditRequest, run_audit
from .generate import generate
from .matching import Context
from .model import Severity
from .output import FORMATS, render, render_effective_text
from .parser import parse_config
from .paths import PathDisplay
from .resolver import resolve
from .rules import RULES


def _ak_arg(text: str) -> tuple[str, Path]:
    head, sep, tail = text.partition("=")
    if sep and head and not any(c in head for c in "/\\:"):
        return head, Path(tail)
    p = Path(text)
    if p.parent.name == ".ssh":
        return p.parent.parent.name or "user", p
    if p.name == "authorized_keys":
        return p.parent.name or "user", p
    return p.name, p


def _context(text: str) -> Context:
    try:
        return Context.parse(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _date(text: str) -> dt.datetime:
    try:
        return dt.datetime.strptime(text, "%Y-%m-%d")
    except ValueError:
        raise argparse.ArgumentTypeError("use YYYY-MM-DD") from None


def _sev(text: str) -> Severity:
    try:
        return Severity.parse(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _emit(text: str, out: Path | None) -> None:
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ssh-audit-lite",
        description="Offline OpenSSH configuration auditor. Reads files only; never connects to a host.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("audit", help="audit config and key files")
    a.add_argument("--dir", type=Path, help="folder with sshd_config, ssh_config, known_hosts, authorized_keys/<user>")
    a.add_argument("--sshd", type=Path, help="sshd_config to audit")
    a.add_argument("--ssh", type=Path, help="ssh_config to audit")
    a.add_argument("--authorized-keys", type=_ak_arg, action="append", default=[], metavar="[USER=]PATH")
    a.add_argument("--known-hosts", type=Path, action="append", default=[], metavar="PATH")
    a.add_argument("--context", type=_context, action="append", default=[], metavar="SPEC",
                   help="connection context, e.g. user=alice,groups=wheel+dev,addr=203.0.113.9,port=22,host=c.example.com")
    a.add_argument("--sysroot", type=Path, help="map absolute Include paths under this folder")
    a.add_argument("--format", choices=FORMATS, default="text")
    a.add_argument("-o", "--output", type=Path)
    a.add_argument("--min-severity", type=_sev, default=Severity.INFO)
    a.add_argument("--fail-on", default="high", help="exit 1 if a finding is at or above this severity (or 'never')")
    a.add_argument("--now", type=_date, help="date used for expiry-time checks (YYYY-MM-DD)")

    e = sub.add_parser("effective", help="show the effective config with provenance, like sshd -T -C")
    g = e.add_mutually_exclusive_group(required=True)
    g.add_argument("--sshd", type=Path)
    g.add_argument("--ssh", type=Path)
    e.add_argument("--context", type=_context, action="append", default=[], metavar="SPEC")
    e.add_argument("--sysroot", type=Path)
    e.add_argument("--format", choices=("text", "json"), default="text")
    e.add_argument("--no-explain", action="store_true", help="values only, no file:line")

    r = sub.add_parser("rules", help="list the rules")
    r.add_argument("--format", choices=("text", "json"), default="text")

    gen = sub.add_parser("generate", help="write synthetic config sets with seeded faults")
    gen.add_argument("--out", type=Path, required=True)
    gen.add_argument("--seed", type=int, default=1)
    gen.add_argument("--cases", type=int, default=40)
    gen.add_argument("--hardened", type=int, default=10)

    ev = sub.add_parser("eval", help="precision and recall per rule on generated cases")
    ev.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3])
    ev.add_argument("--cases", type=int, default=60)
    ev.add_argument("--hardened", type=int, default=20)
    ev.add_argument("--format", choices=("markdown", "json"), default="markdown")
    ev.add_argument("-o", "--output", type=Path)
    return p


def cmd_audit(args) -> int:
    req = AuditRequest.from_dir(args.dir) if args.dir else AuditRequest()
    req.sshd = args.sshd or req.sshd
    req.ssh = args.ssh or req.ssh
    req.authorized_keys += args.authorized_keys
    req.known_hosts += args.known_hosts
    req.contexts = args.context
    req.sysroot = args.sysroot
    req.now = args.now
    if not req.all_paths():
        print("ssh-audit-lite: nothing to audit (give --dir or at least one file)", file=sys.stderr)
        return 2
    missing = [p for p in req.all_paths() if not p.is_file()]
    if missing:
        print(f"ssh-audit-lite: file not found: {missing[0].name}", file=sys.stderr)
        return 2
    result = run_audit(req)
    _emit(render(result.filtered(args.min_severity), args.format), args.output)
    if args.fail_on.lower() == "never":
        return 0
    limit = Severity.parse(args.fail_on)
    return 1 if any(f.severity >= limit for f in result.findings) else 0


def cmd_effective(args) -> int:
    path = args.sshd or args.ssh
    kind = "sshd" if args.sshd else "ssh"
    if not path.is_file():
        print(f"ssh-audit-lite: file not found: {path.name}", file=sys.stderr)
        return 2
    cfg = parse_config(path, kind, PathDisplay(path.parent), args.sysroot)
    contexts = args.context or [Context(label="global") if kind == "sshd" else Context(host=ANY_HOST, label="any other host")]
    effs = [resolve(cfg, c) for c in contexts]
    if args.format == "json":
        payload = {"kind": kind, "files": cfg.files, "issues": [i.to_dict() for i in cfg.issues],
                   "effective": [e.to_dict() for e in effs]}
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        for i in cfg.issues:
            print(f"# {i.level}: {i.source or '-'}: {i.message}")
        sys.stdout.write("\n".join(render_effective_text(e, not args.no_explain) for e in effs))
    return 0


def cmd_rules(args) -> int:
    if args.format == "json":
        sys.stdout.write(json.dumps([RULES[r].to_dict() for r in sorted(RULES)], indent=2) + "\n")
    else:
        for rid in sorted(RULES):
            r = RULES[rid]
            print(f"{r.id:8} {r.severity.label:8} {r.target:16} {r.title}")
    return 0


def cmd_generate(args) -> int:
    made = generate(args.out, args.seed, args.cases, args.hardened)
    print(f"wrote {len(made)} synthetic case folders (seed {args.seed})")
    return 0


def cmd_eval(args) -> int:
    from .evaluation import run_eval, to_markdown

    res = run_eval(args.seeds, args.cases, args.hardened)
    text = to_markdown(res) if args.format == "markdown" else json.dumps(res.to_dict(), indent=2) + "\n"
    _emit(text, args.output)
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    args = build_parser().parse_args(argv)
    try:
        return {"audit": cmd_audit, "effective": cmd_effective, "rules": cmd_rules,
                "generate": cmd_generate, "eval": cmd_eval}[args.cmd](args)
    except ValueError as exc:
        print(f"ssh-audit-lite: {exc}", file=sys.stderr)
        return 2
