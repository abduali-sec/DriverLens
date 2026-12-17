"""Command-line interface for DriverLens."""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import __version__
from .core import build_report, render_text


def _write_report(report: dict[str, Any], destination: Path) -> None:
    destination = destination.expanduser()
    parent = destination.parent
    if not parent.exists():
        parent.mkdir(parents=True, mode=0o700)
    fd, temp_name = tempfile.mkstemp(prefix=f".{destination.name}.", suffix=".tmp", dir=str(parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_name, 0o600)
        os.replace(temp_name, destination)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="driverlens",
        description="Read-only Linux driver and firmware diagnostics. No root or pip required.",
        epilog="Examples: driverlens --doctor | driverlens --verbose | driverlens --json | driverlens --save-report report.json",
    )
    parser.add_argument("--version", action="version", version=f"DriverLens {__version__}")
    parser.add_argument("--doctor", action="store_true", help="run a concise driver health check (default)")
    parser.add_argument("--verbose", action="store_true", help="show detected PCI devices and matched kernel events")
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    parser.add_argument("--save-report", metavar="FILE", help="save a local JSON report with owner-only permissions")
    parser.add_argument("--no-color", action="store_true", help="disable terminal colors")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = make_parser()
    args = parser.parse_args(argv)
    report = build_report()

    if args.save_report:
        try:
            _write_report(report, Path(args.save_report))
        except OSError as exc:
            print(f"driverlens: cannot save report: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(f"Report saved: {Path(args.save_report).expanduser()}", file=sys.stderr)
        else:
            print(f"Report saved: {Path(args.save_report).expanduser()}")

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        use_color = sys.stdout.isatty() and not args.no_color
        print(render_text(report, verbose=args.verbose, color=use_color))

    return {"OK": 0, "INFO": 0, "WARN": 1, "FAIL": 2}.get(report["summary"]["status"], 2)
