"""Scan many sites at once and rank them, worst first.

Useful for an organisation's list of domains, a bug bounty program's in-scope hosts, or checking a
batch of staging sites before a release.
"""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

import httpx

from .checks import Level
from .scanner import Report, ScanError, scan

MAX_WORKERS = 20  # polite: never more than this many requests in flight


@dataclass(frozen=True)
class Row:
    target: str
    report: Report | None = None
    error: str | None = None

    def names(self, level: Level) -> list[str]:
        return [r.name for r in self.report.results if r.level is level] if self.report else []

    def count(self, level: Level) -> int:
        return len(self.names(level))


def read_targets(lines: Iterable[str]) -> list[str]:
    """One URL or hostname per line. Blank lines and # comments are skipped, duplicates dropped."""
    targets: list[str] = []
    seen: set[str] = set()
    for line in lines:
        target = line.split("#", 1)[0].strip()
        if target and target.lower() not in seen:
            seen.add(target.lower())
            targets.append(target)
    return targets


def scan_all(
    targets: list[str],
    *,
    workers: int = 5,
    timeout: float = 10.0,
    client: httpx.Client | None = None,
) -> list[Row]:
    """Scan every target; one that can't be fetched becomes a Row with an error, not an exception."""
    owns = client is None
    client = client or httpx.Client(timeout=timeout, follow_redirects=True)

    def one(target: str) -> Row:
        try:
            return Row(target, report=scan(target, client=client))
        except ScanError as e:
            return Row(target, error=str(e))

    try:
        with ThreadPoolExecutor(max_workers=max(1, min(workers, MAX_WORKERS))) as pool:
            return rank(list(pool.map(one, targets)))
    finally:
        if owns:
            client.close()


def rank(rows: list[Row]) -> list[Row]:
    """Lowest score first; ties by most failures, then name. Sites that couldn't be scanned go last."""
    return sorted(
        rows,
        key=lambda r: (r.report is None, r.report.score if r.report else 0, -r.count(Level.FAIL), r.target),
    )


def summary(rows: list[Row]) -> str:
    grades = Counter(r.report.grade for r in rows if r.report)
    parts = [f"{grades[g]} {g}" for g in "ABCDF" if grades[g]]
    errors = sum(1 for r in rows if r.error)
    if errors:
        parts.append(f"{errors} could not be scanned")
    noun = "site" if len(rows) == 1 else "sites"
    return f"{len(rows)} {noun}: " + ", ".join(parts)


def _shorten(names: list[str], keep: int = 2) -> str:
    if len(names) <= keep:
        return ", ".join(names)
    return ", ".join(names[:keep]) + f", +{len(names) - keep} more"


def to_table(rows: list[Row], *, color: bool = False) -> str:
    red, yellow, green, grey, reset = (
        ("\033[31m", "\033[33m", "\033[32m", "\033[90m", "\033[0m") if color else ("",) * 5
    )
    paint = {"A": green, "B": green, "C": yellow, "D": yellow, "F": red}
    width = max([len(r.target) for r in rows] + [4])
    lines = [f"  {'grade':^5}  {'score':>5}  {'site'.ljust(width)}  {'fail':>4}  {'warn':>4}  worst problems"]
    for r in rows:
        if r.report is None:
            dash = f"  {'-':^5}  {'-':>5}  {r.target.ljust(width)}  {'-':>4}  {'-':>4}  "
            lines.append(dash + f"{grey}{r.error}{reset}")
            continue
        g = r.report.grade
        problems = _shorten(r.names(Level.FAIL)) or _shorten(r.names(Level.WARN)) or "none"
        lines.append(
            f"  {paint[g]}{g:^5}{reset}  {r.report.score:>5}  {r.target.ljust(width)}"
            f"  {r.count(Level.FAIL):>4}  {r.count(Level.WARN):>4}  {problems}"
        )
    lines += ["", summary(rows)]
    return "\n".join(lines)


CSV_COLUMNS = [
    "target", "final_url", "status", "score", "grade", "fail", "warn", "pass",
    "failing_checks", "warning_checks", "error",
]  # fmt: skip


def _cell(value: object) -> object:
    """Stop spreadsheet formula injection (CWE-1236): a cell starting with = + - @ would run as a formula
    in Excel or Sheets. Targets come from a file someone else may have written, so quote them."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def to_csv(rows: list[Row]) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(CSV_COLUMNS)
    for r in rows:
        rep = r.report
        values = [
            r.target,
            rep.url if rep else "",
            rep.status if rep else "",
            rep.score if rep else "",
            rep.grade if rep else "",
            r.count(Level.FAIL) if rep else "",
            r.count(Level.WARN) if rep else "",
            r.count(Level.PASS) if rep else "",
            "; ".join(r.names(Level.FAIL)),
            "; ".join(r.names(Level.WARN)),
            r.error or "",
        ]
        w.writerow([_cell(v) for v in values])
    return out.getvalue()


def to_json(rows: list[Row]) -> str:
    sites = []
    for r in rows:
        if r.report is None:
            sites.append({"target": r.target, "error": r.error})
            continue
        sites.append(
            {
                "target": r.target,
                "url": r.report.url,
                "status": r.report.status,
                "score": r.report.score,
                "grade": r.report.grade,
                "summary": {
                    lvl.value: r.count(lvl) for lvl in (Level.FAIL, Level.WARN, Level.PASS, Level.INFO)
                },
                "results": [
                    {"name": x.name, "level": x.level.value, "detail": x.detail, "value": x.value}
                    for x in r.report.results
                ],
            }
        )
    return json.dumps({"summary": summary(rows), "sites": sites}, indent=2)
