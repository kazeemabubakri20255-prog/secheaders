"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from . import __version__, bulk
from .checks import Level
from .report import to_json, to_table
from .scanner import ScanError, scan

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="secheaders",
        description="Audit a site's HTTP security headers and cookie flags.",
    )
    p.add_argument("url", nargs="?", help="URL or hostname to check (https:// assumed if no scheme)")
    p.add_argument(
        "--list",
        metavar="FILE",
        help="scan every URL or hostname in FILE (one per line, # comments; - for stdin) and rank them",
    )
    p.add_argument("--csv", metavar="FILE", help="with --list: also write the results to FILE as CSV")
    p.add_argument(
        "--workers",
        type=int,
        default=5,
        help=f"with --list: sites scanned at once (default: 5, max: {bulk.MAX_WORKERS})",
    )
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
    parser = build_parser()
    args = parser.parse_args(argv)
    if (args.url is None) == (args.list is None):
        parser.error("give one URL, or --list FILE")
    if args.list is None and args.csv:
        parser.error("--csv needs --list")
    trigger = {"fail": {Level.FAIL}, "warn": {Level.FAIL, Level.WARN}, "never": set()}[args.fail_on]
    if args.list is not None:
        return _main_list(args, trigger)

    try:
        report = scan(args.url, timeout=args.timeout)
    except ScanError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR

    if args.json:
        print(to_json(report))
    else:
        print(to_table(report, color=not args.no_color and sys.stdout.isatty()))

    return EXIT_FINDINGS if any(r.level in trigger for r in report.results) else EXIT_OK


def _main_list(args: argparse.Namespace, trigger: set[Level]) -> int:
    try:
        if args.list == "-":
            targets = bulk.read_targets(sys.stdin)
        else:
            with open(args.list, encoding="utf-8") as f:
                targets = bulk.read_targets(f)
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR
    if not targets:
        print(f"error: no URLs or hostnames in {args.list}", file=sys.stderr)
        return EXIT_ERROR

    rows = bulk.scan_all(targets, workers=args.workers, timeout=args.timeout)
    if args.json:
        print(bulk.to_json(rows))
    else:
        print(bulk.to_table(rows, color=not args.no_color and sys.stdout.isatty()))
    if args.csv:
        try:
            with open(args.csv, "w", encoding="utf-8", newline="") as f:
                f.write(bulk.to_csv(rows))
        except OSError as e:
            print(f"error: {e}", file=sys.stderr)
            return EXIT_ERROR
        print(f"wrote {args.csv}", file=sys.stderr)

    # A site that couldn't be scanned is an error, like a single URL that can't be fetched.
    if any(r.error for r in rows):
        return EXIT_ERROR
    found = any(x.level in trigger for r in rows if r.report for x in r.report.results)
    return EXIT_FINDINGS if found else EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
