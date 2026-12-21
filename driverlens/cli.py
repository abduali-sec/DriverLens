"""Command-line interface for DriverLens."""
from __future__ import annotations

import argparse
import html
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import __version__
from .core import build_report, render_html, render_text
from .compare import BaselineError, compare_reports, load_baseline


def _atomic_write(text: str, destination: Path) -> None:
    destination = destination.expanduser()
    parent = destination.parent
    if not parent.exists():
        parent.mkdir(parents=True, mode=0o700)
    fd, temp_name = tempfile.mkstemp(prefix=f".{destination.name}.", suffix=".tmp", dir=str(parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            if not text.endswith("\n"):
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


def _write_report(report: dict[str, Any], destination: Path) -> None:
    _atomic_write(json.dumps(report, indent=2, ensure_ascii=False), destination)


def _write_html(report: dict[str, Any], destination: Path) -> None:
    _atomic_write(render_html(report), destination)


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="driverlens",
        description="Read-only Linux driver and firmware diagnostics. No root or pip required.",
        epilog=("Examples: driverlens | driverlens --verbose | driverlens --deep "
                "| driverlens --compatibility | driverlens --module-audit --verbose | driverlens --kernel-security | driverlens --security-audit | driverlens --telemetry | driverlens --json | driverlens --save-report report.json | driverlens --html-report report.html"),
    )
    parser.add_argument("--version", action="version", version=f"DriverLens {__version__}")
    parser.add_argument("--doctor", action="store_true", help="run a concise driver health check (default)")
    parser.add_argument("--verbose", action="store_true", help="show PCI/USB devices and matched kernel events")
    parser.add_argument("--deep", action="store_true", help="resolve PCI/USB modaliases to candidate modules using modprobe -R")
    parser.add_argument("--compatibility", "--check-compatibility", dest="compatibility", action="store_true", help="analyse candidate driver modules and compare their vermagic with the running kernel (read-only)")
    parser.add_argument("--module-audit", action="store_true", help="audit currently loaded kernel modules, metadata and taint markers (read-only)")
    parser.add_argument("--kernel-security", action="store_true", help="inspect Secure Boot, kernel lockdown, module signature policy and kernel taint (read-only)")
    parser.add_argument("--security-audit", action="store_true", help="run both loaded-module and kernel-security audits (read-only)")
    parser.add_argument("--telemetry", "--performance-snapshot", dest="telemetry", action="store_true", help="collect a one-time read-only temperature, fan, GPU and network snapshot from sysfs")
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    parser.add_argument("--save-report", metavar="FILE", help="save a local JSON report with owner-only permissions")
    parser.add_argument("--html-report", metavar="FILE", help="save a self-contained HTML report with owner-only permissions")
    parser.add_argument("--compare-report", metavar="BASELINE.json", help="compare current PCI/USB devices and driver bindings with a saved DriverLens JSON report")
    parser.add_argument("--fail-on-change", action="store_true", help="return exit code 1 when --compare-report detects changes")
    parser.add_argument("--no-color", action="store_true", help="disable terminal colors")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = make_parser()
    args = parser.parse_args(argv)
    deep_scan = args.deep or args.compatibility
    module_audit = args.module_audit or args.security_audit
    kernel_security = args.kernel_security or args.security_audit
    if args.fail_on_change and not args.compare_report:
        parser.error("--fail-on-change requires --compare-report")
    report = build_report(deep=deep_scan, module_audit=module_audit, kernel_security=kernel_security, telemetry=args.telemetry)

    if args.compare_report:
        try:
            baseline = load_baseline(Path(args.compare_report))
            report["comparison"] = compare_reports(baseline, report)
        except BaselineError as exc:
            print(f"driverlens: invalid baseline report: {exc}", file=sys.stderr)
            return 2

    if args.save_report:
        try:
            _write_report(report, Path(args.save_report))
        except OSError as exc:
            print(f"driverlens: cannot save JSON report: {exc}", file=sys.stderr)
            return 2
        print(f"JSON report saved: {Path(args.save_report).expanduser()}", file=sys.stderr if args.json else sys.stdout)

    if args.html_report:
        try:
            _write_html(report, Path(args.html_report))
        except OSError as exc:
            print(f"driverlens: cannot save HTML report: {exc}", file=sys.stderr)
            return 2
        print(f"HTML report saved: {Path(args.html_report).expanduser()}", file=sys.stderr if args.json else sys.stdout)

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        use_color = sys.stdout.isatty() and not args.no_color
        print(render_text(report, verbose=args.verbose or deep_scan, color=use_color))

    if args.compatibility and report.get("compatibility", {}).get("status") == "WARN":
        return 1
    if module_audit and report.get("module_audit", {}).get("status") == "WARN":
        return 1
    if kernel_security and report.get("kernel_security", {}).get("status") == "WARN":
        return 1
    if args.fail_on_change and report.get("comparison", {}).get("status") == "CHANGED":
        return 1
    return {"OK": 0, "INFO": 0, "WARN": 1, "FAIL": 2}.get(report["summary"]["status"], 2)
