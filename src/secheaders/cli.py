"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from . import __version__
from .checks import Level
from .report import to_json, to_table
from .scanner import ScanError, scan

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="secheaders",
        description="Audit a site's HTTP security headers and cookie flags.",
    )
    p.add_argument("url", help="URL or hostname to check (https:// assumed if no scheme)")
    p.add_argument("--json", action="store_true", help="output JSON instead of a table")
    p.add_argument("--timeout", type=float, default=10.0, help="request timeout in seconds (default: 10)")
    p.add_argument(
        "--fail-on",
        choices=["fail", "warn", "never"],
        default="fail",
        help="exit 1 when a result at this level or worse is present (default: fail)",
    )
    p.add_argument("--no-color", action="store_true", help="disable colored output")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = scan(args.url, timeout=args.timeout)
    except ScanError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR

    if args.json:
        print(to_json(report))
    else:
        print(to_table(report, color=not args.no_color and sys.stdout.isatty()))

    trigger = {"fail": {Level.FAIL}, "warn": {Level.FAIL, Level.WARN}, "never": set()}[args.fail_on]
    return EXIT_FINDINGS if any(r.level in trigger for r in report.results) else EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
