"""Terminal and JSON reporting."""
from __future__ import annotations

import json

from . import __version__
from .models import BucketResult, Severity

_ICON = {
    Severity.CRITICAL: "[CRITICAL]",
    Severity.HIGH: "[HIGH]    ",
    Severity.MEDIUM: "[MEDIUM]  ",
    Severity.LOW: "[LOW]     ",
    Severity.INFO: "[INFO]    ",
}


def render_text(results: list[BucketResult]) -> str:
    lines = [f"bucket-hunter {__version__} — cloud storage exposure check", ""]
    for r in results:
        lines.append(f"{r.provider.upper()}  {r.name}  —  state: {r.state.value}")
        for f in sorted(r.findings, key=lambda x: -x.severity.rank):
            lines.append(f"  {_ICON[f.severity]} {f.title}")
            lines.append(f"             evidence: {f.evidence}")
            lines.append(f"             fix:      {f.fix}")
        if r.object_keys:
            lines.append(f"  sample keys: {', '.join(r.object_keys)}")
        for note in r.notes:
            lines.append(f"  note: {note}")
        lines.append("")
    worst = max((r.max_severity for r in results), key=lambda s: s.rank,
                default=Severity.INFO)
    exposed = sum(1 for r in results if r.max_severity.rank >= Severity.MEDIUM.rank)
    lines.append(
        f"Summary: {len(results)} target(s) checked, {exposed} with "
        f"medium-or-higher findings, worst severity: {worst.value}"
    )
    return "\n".join(lines)


def render_json(results: list[BucketResult]) -> str:
    worst = max((r.max_severity for r in results), key=lambda s: s.rank,
                default=Severity.INFO)
    payload = {
        "tool": "bucket-hunter",
        "version": __version__,
        "worst_severity": worst.value,
        "results": [r.to_dict() for r in results],
    }
    return json.dumps(payload, indent=2)
