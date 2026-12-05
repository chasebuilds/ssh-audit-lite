"""Report writers: text, JSON, SARIF 2.1.0 and HTML."""

from __future__ import annotations

from ..audit import AuditResult
from .html import render_html
from .jsonout import render_json, to_data
from .sarif import render_sarif, to_sarif
from .text import render_effective_text, render_text

FORMATS = ("text", "json", "sarif", "html")


def render(result: AuditResult, fmt: str) -> str:
    if fmt == "text":
        return render_text(result)
    if fmt == "json":
        return render_json(result)
    if fmt == "sarif":
        return render_sarif(result)
    if fmt == "html":
        return render_html(result)
    raise ValueError(f"unknown format {fmt!r}")


__all__ = ["FORMATS", "render", "render_effective_text", "render_html", "render_json", "render_sarif", "render_text",
           "to_data", "to_sarif"]
