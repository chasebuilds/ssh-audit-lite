"""Shared data types: severities, source locations, findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, text: str) -> Severity:
        try:
            return cls[text.strip().upper()]
        except KeyError:
            raise ValueError(f"unknown severity: {text!r}") from None

    @property
    def sarif_level(self) -> str:
        if self >= Severity.HIGH:
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"


@dataclass(frozen=True, order=True)
class Source:
    """A file:line location. `file` is always a display path, never absolute."""

    file: str
    line: int

    def __str__(self) -> str:
        return f"{self.file}:{self.line}"


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    message: str
    source: Source | None = None
    context: str | None = None
    evidence: str | None = None
    extra: dict = field(default_factory=dict)

    def key(self) -> tuple:
        return (
            -int(self.severity),
            self.rule_id,
            self.source.file if self.source else "",
            self.source.line if self.source else 0,
            self.context or "",
            self.message,
        )

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.label,
            "message": self.message,
            "file": self.source.file if self.source else None,
            "line": self.source.line if self.source else None,
            "context": self.context,
            "evidence": self.evidence,
        }


@dataclass
class Issue:
    """A parse or input problem (not a security finding)."""

    message: str
    source: Source | None = None
    level: str = "warning"

    def to_dict(self) -> dict:
        return {
            "level": self.level,
            "message": self.message,
            "file": self.source.file if self.source else None,
            "line": self.source.line if self.source else None,
        }
