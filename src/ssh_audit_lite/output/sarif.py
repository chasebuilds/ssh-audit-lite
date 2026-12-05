"""SARIF 2.1.0 writer. Artifact URIs are relative and resolved against %SRCROOT%."""

from __future__ import annotations

import json

from ..audit import AuditResult
from ..rules import RULES

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def to_sarif(result: AuditResult) -> dict:
    rule_ids = sorted(RULES)
    index = {rid: i for i, rid in enumerate(rule_ids)}
    rules = []
    for rid in rule_ids:
        r = RULES[rid]
        entry = {
            "id": r.id,
            "name": r.name,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.explanation},
            "help": {"text": f"{r.explanation} Fix: {r.fix}"},
            "defaultConfiguration": {"level": r.severity.sarif_level},
            "properties": {"severity": r.severity.label, "target": r.target, "tags": ["security", "ssh"]},
        }
        if r.references:
            entry["helpUri"] = r.references[0]
        rules.append(entry)

    results = []
    for f in result.findings:
        res = {
            "ruleId": f.rule_id,
            "ruleIndex": index[f.rule_id],
            "level": f.severity.sarif_level,
            "message": {"text": f.message},
            "properties": {"severity": f.severity.label},
        }
        if f.context:
            res["properties"]["context"] = f.context
        if f.source:
            phys = {"artifactLocation": {"uri": f.source.file, "uriBaseId": "SRCROOT"}}
            if f.source.line > 0:
                phys["region"] = {"startLine": f.source.line}
            res["locations"] = [{"physicalLocation": phys}]
        results.append(res)

    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ssh-audit-lite", "version": result.version, "rules": rules}},
            "originalUriBaseIds": {"SRCROOT": {"description": {"text": "Folder that holds the audited files"}}},
            "artifacts": [{"location": {"uri": p, "uriBaseId": "SRCROOT"}} for p in result.all_files()],
            "results": results,
        }],
    }


def render_sarif(result: AuditResult) -> str:
    return json.dumps(to_sarif(result), indent=2, ensure_ascii=False) + "\n"
