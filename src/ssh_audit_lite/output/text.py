from __future__ import annotations

from ..audit import AuditResult
from ..resolver import Effective
from ..rules import RULES


def render_effective_text(eff: Effective, explain: bool = True) -> str:
    lines = [f"# effective {eff.kind} config for {eff.context.name}"]
    for b in eff.matched_blocks:
        lines.append(f"# matched: {b.header} ({b.source})")
    for n in eff.notes:
        lines.append(f"# note: {n}")
    width = max((len(k) + 1 + len(s.value) for k, s in eff.settings.items()), default=0)
    for k in sorted(eff.settings):
        s = eff.settings[k]
        body = f"{k} {s.value}"
        if explain:
            prov = s.provenance
            if s.ignored:
                prov += "; ignored " + ", ".join(str(i) for i in s.ignored)
            body = f"{body:<{min(width, 60)}}  # {prov}"
        lines.append(body)
    return "\n".join(lines) + "\n"


def render_text(result: AuditResult) -> str:
    out: list[str] = []
    out.append(f"ssh-audit-lite {result.version}: {len(result.findings)} findings in {len(result.inputs)} input file(s)")
    counts = ", ".join(f"{k} {v}" for k, v in result.counts().items() if v)
    if counts:
        out.append(f"  {counts}")
    out.append("")
    for f in result.findings:
        loc = ""
        if f.source:
            loc = f.source.file if f.source.line == 0 else str(f.source)
        out.append(f"[{f.severity.label.upper():8}] {f.rule_id} {RULES[f.rule_id].name}  {loc}")
        out.append(f"           {f.message}")
        if f.context and f.context != "global":
            out.append(f"           context: {f.context}")
        out.append(f"           fix: {RULES[f.rule_id].fix}")
    if result.issues:
        out.append("")
        out.append("Parse issues:")
        for i in result.issues:
            out.append(f"  {i.level}: {i.source or '-'}: {i.message}")
    return "\n".join(out) + "\n"
