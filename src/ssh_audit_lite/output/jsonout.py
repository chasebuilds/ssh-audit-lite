from __future__ import annotations

import json

from ..audit import AuditResult
from ..rules import RULES


def to_data(result: AuditResult) -> dict:
    used = sorted({f.rule_id for f in result.findings})
    return {
        "tool": "ssh-audit-lite",
        "version": result.version,
        "offline": True,
        "inputs": result.inputs,
        "summary": {"findings": len(result.findings), "by_severity": result.counts()},
        "findings": [f.to_dict() for f in result.findings],
        "issues": [i.to_dict() for i in result.issues],
        "effective": {
            "sshd": [e.to_dict() for e in result.sshd_effective],
            "ssh": [e.to_dict() for e in result.ssh_effective],
        },
        "authorized_keys": [k.to_dict() for k in result.keys],
        "known_hosts": [k.to_dict() for k in result.known_hosts],
        "rules": {rid: RULES[rid].to_dict() for rid in used},
    }


def render_json(result: AuditResult) -> str:
    return json.dumps(to_data(result), indent=2, ensure_ascii=False) + "\n"
