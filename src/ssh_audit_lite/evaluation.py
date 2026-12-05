"""Precision and recall per rule on generated cases.

Scoring is at the (case, rule id) level: a rule counts as a true positive in a
case if the case's labels expect it and the audit reports it at least once.
The same author wrote the generator and the auditor, so these numbers only
show that the checks fire on the faults they were built for.
"""

from __future__ import annotations

import datetime as dt
import json
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .audit import AuditRequest, run_audit
from .generate import generate
from .rules import RULES

FIXED_NOW = dt.datetime(2026, 6, 1)


@dataclass
class Score:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float | None:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else None

    @property
    def recall(self) -> float | None:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None


@dataclass
class EvalResult:
    seeds: list[int]
    cases: int = 0
    hardened: int = 0
    per_rule: dict[str, Score] = field(default_factory=lambda: defaultdict(Score))
    hardened_fp: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    misses: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "seeds": self.seeds,
            "cases": self.cases,
            "hardened_cases": self.hardened,
            "hardened_false_positives": dict(sorted(self.hardened_fp.items())),
            "per_rule": {
                r: {"tp": s.tp, "fp": s.fp, "fn": s.fn, "precision": s.precision, "recall": s.recall}
                for r, s in sorted(self.per_rule.items())
            },
            "misses": self.misses,
        }


def score_folder(folder: Path, result: EvalResult) -> None:
    labels = json.loads((folder / "labels.json").read_text(encoding="utf-8"))
    req = AuditRequest.from_dir(folder)
    req.now = FIXED_NOW
    got = {f.rule_id for f in run_audit(req).findings}
    expected = set(labels["expected"])
    if labels["hardened"]:
        result.hardened += 1
        for r in got:
            result.hardened_fp[r] += 1
        return
    result.cases += 1
    for r in expected | got:
        s = result.per_rule[r]
        if r in expected and r in got:
            s.tp += 1
        elif r in got:
            s.fp += 1
        else:
            s.fn += 1
            result.misses.append(f"seed {labels['seed']} {folder.name}: missed {r}")


def run_eval(seeds: list[int], cases: int = 60, hardened: int = 20, workdir: Path | None = None) -> EvalResult:
    result = EvalResult(seeds=seeds)
    with tempfile.TemporaryDirectory(prefix="ssh-audit-lite-eval-") as tmp:
        base = workdir or Path(tmp)
        for seed in seeds:
            for folder in generate(base / f"seed-{seed}", seed, cases, hardened):
                score_folder(folder, result)
    return result


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x * 100:.1f}%"


def to_markdown(res: EvalResult) -> str:
    lines = [
        "Synthetic data only. The same author wrote the generator and the auditor, so these scores only show "
        "that the checks fire on the faults they were built for, not how they do on real configs.",
        "",
        f"Seeds {', '.join(map(str, res.seeds))}: {res.cases} seeded cases, {res.hardened} hardened cases.",
        "",
        "| Rule | Name | TP | FP | FN | Precision | Recall |",
        "|---|---|---:|---:|---:|---:|---:|",
    ]
    for rid in sorted(RULES):
        s = res.per_rule.get(rid)
        if s is None:
            continue
        lines.append(f"| {rid} | {RULES[rid].name} | {s.tp} | {s.fp} | {s.fn} | {_pct(s.precision)} | {_pct(s.recall)} |")
    total = Score(sum(s.tp for s in res.per_rule.values()), sum(s.fp for s in res.per_rule.values()),
                  sum(s.fn for s in res.per_rule.values()))
    lines.append(f"| all | | {total.tp} | {total.fp} | {total.fn} | {_pct(total.precision)} | {_pct(total.recall)} |")
    lines.append("")
    fp = sum(res.hardened_fp.values())
    detail = ", ".join(f"{k} x{v}" for k, v in sorted(res.hardened_fp.items())) or "none"
    lines.append(f"False positives on {res.hardened} hardened configs: {fp} ({detail}).")
    return "\n".join(lines) + "\n"
