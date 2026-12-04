"""Render a Report as a terminal table or JSON."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict

from .checks import Level
from .scanner import Report

_ORDER = [Level.FAIL, Level.WARN, Level.PASS, Level.INFO]
_COLOR = {Level.FAIL: "\033[31m", Level.WARN: "\033[33m", Level.PASS: "\033[32m", Level.INFO: "\033[90m"}
_MARK = {Level.FAIL: "FAIL", Level.WARN: "WARN", Level.PASS: "PASS", Level.INFO: "INFO"}
_RESET = "\033[0m"


def to_json(report: Report) -> str:
    counts = Counter(r.level for r in report.results)
    return json.dumps(
        {
            "url": report.url,
            "status": report.status,
            "score": report.score,
            "grade": report.grade,
            "summary": {lvl.value: counts.get(lvl, 0) for lvl in _ORDER},
            "results": [{**asdict(r), "level": r.level.value} for r in report.results],
        },
        indent=2,
    )


def to_table(report: Report, *, color: bool = False) -> str:
    rows = sorted(report.results, key=lambda r: _ORDER.index(r.level))
    width = max((len(r.name) for r in rows), default=0)
    lines = [f"{report.url}  [{report.status}]  score {report.score}/100  grade {report.grade}", ""]
    for r in rows:
        mark = _MARK[r.level]
        if color:
            mark = _COLOR[r.level] + mark + _RESET
        lines.append(f"  {mark}  {r.name.ljust(width)}  {r.detail}")
    counts = Counter(r.level for r in report.results)
    lines.append("")
    lines.append("  ".join(f"{lvl.value}: {counts.get(lvl, 0)}" for lvl in _ORDER))
    return "\n".join(lines)
