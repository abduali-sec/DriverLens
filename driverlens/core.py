"""Read-only Linux driver and firmware diagnostics built on sysfs."""
from __future__ import annotations

import datetime as _dt
import os
import platform
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Iterable


PCI_CLASS_NAMES = {
    "01": "Storage controller",
    "02": "Network controller",
    "03": "Display controller",
    "04": "Multimedia controller",
    "05": "Memory controller",
    "06": "Bridge",
    "07": "Communication controller",
    "08": "System peripheral",
    "09": "Input device controller",
    "0a": "Docking station",
    "0b": "Processor",
    "0c": "Serial bus controller",
    "0d": "Wireless controller",
    "0e": "Intelligent controller",
    "10": "Encryption controller",
    "11": "Signal processing controller",
}

FIRMWARE_FAILURE = re.compile(
    r"(?:failed to load firmware|failed to load .*firmware|direct firmware load.*failed|"
    r"firmware.*(?:not found|failed)|request_firmware.*failed)", re.IGNORECASE
)
DRIVER_FAILURE = re.compile(
    r"(?:probe of .+ failed|failed to probe|probe.*failed with error|"
    r"unable to enumerate USB device|device descriptor read/.+error)", re.IGNORECASE
)


def _read(path: Path, default: str = "") -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except (OSError, UnicodeError):
        return default


def _driver_name(device_path: Path) -> str | None:
    """Return a device's own bound driver, never inheriting a parent driver."""
    link = device_path / "driver"
    try:
        if link.is_symlink():
            return link.resolve(strict=True).name
    except OSError:
        return None
    return None


def _pci_class_name(raw_class: str) -> str:
    value = raw_class.lower().removeprefix("0x")
    if len(value) >= 2:
        return PCI_CLASS_NAMES.get(value[:2], "Other / unknown class")
    return "Unknown class"


def scan_pci(sysfs_root: Path) -> list[dict[str, Any]]:
    devices_dir = sysfs_root / "bus" / "pci" / "devices"
    results: list[dict[str, Any]] = []
    try:
        entries = sorted(devices_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return results

    for entry in entries:
        try:
            device_path = entry.resolve(strict=True)
        except OSError:
            continue
        vendor = _read(device_path / "vendor").removeprefix("0x")
        device = _read(device_path / "device").removeprefix("0x")
        raw_class = _read(device_path / "class")
        modalias = _read(device_path / "modalias")
        driver = _driver_name(device_path)
        if vendor and not re.fullmatch(r"[0-9a-fA-F]{4}", vendor):
            vendor = ""
        if device and not re.fullmatch(r"[0-9a-fA-F]{4}", device):
            device = ""
        results.append({
            "bus": "PCI",
            "id": entry.name,
            "vendor_id": vendor.lower() or None,
            "device_id": device.lower() or None,
            "class_id": raw_class.lower() or None,
            "class_name": _pci_class_name(raw_class),
            "driver": driver,
            "bound": driver is not None,
            "modalias_present": bool(modalias),
        })
    return results


def scan_usb(sysfs_root: Path) -> dict[str, Any]:
    """Count USB devices and interface driver bindings separately.

    USB parent devices commonly have no direct driver; interface-level driver
    bindings are the useful signal for composite devices.
    """
    devices_dir = sysfs_root / "bus" / "usb" / "devices"
    devices = 0
    interfaces = 0
    bound_interfaces = 0
    unbound_interfaces = 0
    try:
        entries = list(devices_dir.iterdir())
    except OSError:
        entries = []
    for entry in entries:
        name = entry.name
        try:
            resolved = entry.resolve(strict=True)
        except OSError:
            continue
        if ":" in name:
            interfaces += 1
            if _driver_name(resolved):
                bound_interfaces += 1
            else:
                unbound_interfaces += 1
        elif (resolved / "idVendor").exists() and (resolved / "idProduct").exists():
            devices += 1
    return {
        "devices": devices,
        "interfaces": interfaces,
        "bound_interfaces": bound_interfaces,
        "unbound_interfaces": unbound_interfaces,
    }


def loaded_module_count(proc_root: Path, sysfs_root: Path) -> int | None:
    modules_file = proc_root / "modules"
    try:
        lines = [line for line in modules_file.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
        return len(lines)
    except OSError:
        pass
    module_dir = sysfs_root / "module"
    try:
        return sum(1 for item in module_dir.iterdir() if item.is_dir())
    except OSError:
        return None


def read_kernel_warnings() -> tuple[list[str], str | None]:
    journalctl = shutil.which("journalctl")
    if not journalctl:
        return [], "journalctl is not installed"
    try:
        proc = subprocess.run(
            [journalctl, "-k", "-b", "-p", "warning..alert", "--no-pager", "-n", "500", "-o", "cat"],
            capture_output=True, text=True, timeout=8, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return [], "kernel journal could not be read"
    if proc.returncode != 0:
        return [], "kernel journal is unavailable (permissions or journal backend)"
    return proc.stdout.splitlines(), None


def analyse_kernel_log(lines: Iterable[str]) -> dict[str, Any]:
    firmware: list[str] = []
    driver: list[str] = []
    for line in lines:
        clean = line.strip()
        if not clean:
            continue
        if FIRMWARE_FAILURE.search(clean):
            firmware.append(clean[:260])
        elif DRIVER_FAILURE.search(clean):
            driver.append(clean[:260])
    return {
        "firmware_failure_count": len(firmware),
        "driver_probe_warning_count": len(driver),
        "firmware_events": firmware[-20:],
        "driver_events": driver[-20:],
    }


def build_report(
    sysfs_root: Path = Path("/sys"),
    proc_root: Path = Path("/proc"),
    kernel_lines: Iterable[str] | None = None,
    journal_note: str | None = None,
) -> dict[str, Any]:
    pci_dir = sysfs_root / "bus" / "pci" / "devices"
    sysfs_available = sysfs_root.is_dir() and (sysfs_root / "bus").is_dir()
    pci = scan_pci(sysfs_root) if sysfs_available else []
    usb = scan_usb(sysfs_root) if sysfs_available else {
        "devices": 0, "interfaces": 0, "bound_interfaces": 0, "unbound_interfaces": 0
    }
    modules = loaded_module_count(proc_root, sysfs_root)

    if kernel_lines is None:
        kernel_lines, note = read_kernel_warnings()
        journal_note = journal_note or note
    log_summary = analyse_kernel_log(kernel_lines)

    unbound_pci = [device for device in pci if not device["bound"] and device["modalias_present"]]
    warnings: list[str] = []
    info: list[str] = []
    if not sysfs_available:
        status = "FAIL"
        warnings.append("sysfs is unavailable; device information cannot be inspected")
    else:
        if unbound_pci:
            info.append(f"{len(unbound_pci)} PCI device(s) have no directly bound driver")
        if usb["unbound_interfaces"]:
            info.append(f"{usb['unbound_interfaces']} USB interface(s) have no directly bound driver")
        if log_summary["firmware_failure_count"]:
            warnings.append(f"{log_summary['firmware_failure_count']} firmware-load warning(s) found in the current boot journal")
        if log_summary["driver_probe_warning_count"]:
            warnings.append(f"{log_summary['driver_probe_warning_count']} driver-probe warning(s) found in the current boot journal")
        if warnings:
            status = "WARN"
        elif info:
            status = "INFO"
        else:
            status = "OK"

    if journal_note:
        info.append(journal_note)
    if not pci and not usb["devices"] and sysfs_available:
        info.append("No PCI or USB devices were found; this can be normal in containers or virtual machines")
        if status == "OK":
            status = "INFO"

    return {
        "schema_version": 1,
        "application": "DriverLens",
        "version": "0.1.0",
        "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "system": {
            "kernel": platform.release(),
            "architecture": platform.machine(),
            "distribution": _distribution_name(),
        },
        "summary": {
            "status": status,
            "pci_devices": len(pci),
            "pci_bound": sum(1 for item in pci if item["bound"]),
            "pci_unbound": len(unbound_pci),
            "usb_devices": usb["devices"],
            "usb_interfaces": usb["interfaces"],
            "usb_interfaces_bound": usb["bound_interfaces"],
            "loaded_modules": modules,
            "firmware_warnings": log_summary["firmware_failure_count"],
            "driver_probe_warnings": log_summary["driver_probe_warning_count"],
        },
        "warnings": warnings,
        "info": info,
        "pci": pci,
        "usb": usb,
        "kernel_log": log_summary,
        "notes": [
            "A device without a directly bound driver is not automatically broken.",
            "USB drivers are commonly bound to interfaces, not to the parent USB device.",
            "A warning in the kernel journal may be transient or unrelated to a currently used device.",
            "DriverLens is a diagnostic aid, not a definitive hardware certification tool.",
        ],
    }


def _distribution_name() -> str:
    os_release = Path("/etc/os-release")
    try:
        values = {}
        for line in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key] = value.strip().strip('"')
        return values.get("PRETTY_NAME") or values.get("NAME") or "Unknown Linux"
    except OSError:
        return "Unknown Linux"


def render_text(report: dict[str, Any], verbose: bool = False, color: bool = True) -> str:
    status = report["summary"]["status"]
    palette = {"OK": "\033[32m", "INFO": "\033[36m", "WARN": "\033[33m", "FAIL": "\033[31m"}
    reset = "\033[0m" if color else ""
    prefix = palette.get(status, "") if color else ""
    lines = [
        "DriverLens 0.1.0 — Linux Driver Health Check",
        "=" * 48,
        f"Status: {prefix}{status}{reset}",
        f"System: {report['system']['distribution']} ({report['system']['architecture']})",
        f"Kernel: {report['system']['kernel']}",
        "",
        "DEVICE SUMMARY",
        f"  PCI: {report['summary']['pci_bound']}/{report['summary']['pci_devices']} devices bound to a driver",
        f"  USB: {report['summary']['usb_devices']} devices; {report['summary']['usb_interfaces_bound']}/{report['summary']['usb_interfaces']} interfaces bound",
        f"  Loaded modules: {report['summary']['loaded_modules'] if report['summary']['loaded_modules'] is not None else 'unavailable'}",
        f"  Firmware warnings: {report['summary']['firmware_warnings']}",
        f"  Driver-probe warnings: {report['summary']['driver_probe_warnings']}",
    ]
    if report["warnings"]:
        lines.extend(["", "WARNINGS"])
        lines.extend(f"  ! {item}" for item in report["warnings"])
    if report["info"]:
        lines.extend(["", "NOTES"])
        lines.extend(f"  i {item}" for item in report["info"])
    if verbose:
        lines.extend(["", "PCI DEVICES"])
        if not report["pci"]:
            lines.append("  No PCI devices found or sysfs unavailable")
        for item in report["pci"]:
            ids = "".join([item["vendor_id"] or "????", ":", item["device_id"] or "????"])
            driver = item["driver"] or "no direct driver binding"
            lines.append(f"  {item['id']} [{ids}] {item['class_name']} — {driver}")
        if report["kernel_log"]["firmware_events"] or report["kernel_log"]["driver_events"]:
            lines.extend(["", "MATCHED KERNEL JOURNAL EVENTS"])
            for event in report["kernel_log"]["firmware_events"] + report["kernel_log"]["driver_events"]:
                lines.append(f"  {event}")
    lines.extend(["", "Read-only scan. DriverLens does not install, remove, or modify drivers."])
    return "\n".join(lines)
