"""Report rendering: markdown and JSON."""

from __future__ import annotations

import json

from .static_checks import SEVERITY_ORDER, Finding


def merge_findings(static: list[Finding], ai: list[Finding]) -> list[Finding]:
    """Merge static + AI findings, dropping exact duplicates by (title, line)."""
    seen = set()
    merged = []
    for f in sorted(static + ai,
                    key=lambda x: (SEVERITY_ORDER.get(x.severity, 9), x.line)):
        if f.key() in seen:
            continue
        seen.add(f.key())
        merged.append(f)
    return merged


def render_markdown(filename: str, findings: list[Finding],
                    ai_used: bool, ai_error: str | None = None) -> str:
    lines = [f"# Audit report: {filename}", ""]
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = ", ".join(
        f"{counts[s]} {s}" for s in ("High", "Medium", "Low", "Info") if s in counts
    ) or "no findings"
    lines.append(f"**{len(findings)} finding(s): {summary}.**")
    lines.append("")
    if ai_used:
        lines.append("Layers: static checks + Grok review.")
    else:
        lines.append("Layer: static checks only (set XAI_API_KEY for Grok review).")
    if ai_error:
        lines.append(f"Grok review failed and was skipped: {ai_error}")
    lines.append("")
    if not findings:
        lines.append("No issues found by the enabled checks.")
        return "\n".join(lines)
    for f in findings:
        where = f" (line {f.line})" if f.line else ""
        lines.append(f"## [{f.severity}] {f.title}{where}")
        lines.append("")
        lines.append(f"- **ID:** {f.id} | **Source:** {f.source}")
        if f.location:
            lines.append(f"- **Function:** {f.location}")
        lines.append(f"- **Issue:** {f.description}")
        if f.recommendation:
            lines.append(f"- **Fix:** {f.recommendation}")
        lines.append("")
    return "\n".join(lines)


def render_json(filename: str, findings: list[Finding],
                ai_used: bool, ai_error: str | None = None) -> str:
    return json.dumps({
        "file": filename,
        "ai_review": ai_used,
        "ai_error": ai_error,
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "line": f.line,
                "location": f.location,
                "description": f.description,
                "recommendation": f.recommendation,
                "source": f.source,
            }
            for f in findings
        ],
    }, indent=2, ensure_ascii=False)
