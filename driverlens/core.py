"""Read-only Linux hardware, driver and firmware diagnostics."""
from __future__ import annotations

import datetime as _dt
import html
import os
import platform
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Iterable

from .compatibility import analyse_compatibility
from .module_audit import audit_loaded_modules
from .kernel_security import audit_kernel_security
from .telemetry import collect_telemetry
from .core_safety import SAFE_MODULE_NAME


PCI_CLASS_NAMES = {
    "01": "Storage controller", "02": "Network controller", "03": "Display controller",
    "04": "Multimedia controller", "05": "Memory controller", "06": "Bridge",
    "07": "Communication controller", "08": "System peripheral", "09": "Input device controller",
    "0a": "Docking station", "0b": "Processor", "0c": "Serial bus controller",
    "0d": "Wireless controller", "0e": "Intelligent controller", "10": "Encryption controller",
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


def _resolved_name(path: Path) -> str | None:
    try:
        if path.is_symlink():
            return path.resolve(strict=True).name
    except OSError:
        return None
    return None


def _driver_name(device_path: Path) -> str | None:
    """Return a device's own bound driver, never inheriting a parent driver."""
    return _resolved_name(device_path / "driver")


def _driver_module(device_path: Path) -> str | None:
    driver_link = device_path / "driver"
    try:
        driver_path = driver_link.resolve(strict=True)
        module_link = driver_path / "module"
        return _resolved_name(module_link)
    except OSError:
        return None


def resolve_modalias(modalias: str) -> list[str] | None:
    """Resolve a sysfs modalias to candidate modules using modprobe -R (read-only).

    None means modprobe is unavailable or resolution could not be performed;
    an empty list means modprobe ran successfully but found no alias match.
    """
    if not modalias or len(modalias) > 1024 or any(ch.isspace() for ch in modalias):
        return None
    modprobe = shutil.which("modprobe")
    if not modprobe:
        return None
    try:
        proc = subprocess.run(
            [modprobe, "--resolve-alias", modalias],
            capture_output=True, text=True, timeout=3, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode not in (0, 1):
        return None
    names = []
    for line in proc.stdout.splitlines():
        name = line.strip()
        if name and SAFE_MODULE_NAME.fullmatch(name) and name not in names:
            names.append(name)
    return names


def _pci_class_name(raw_class: str) -> str:
    value = raw_class.lower().removeprefix("0x")
    if len(value) >= 2:
        return PCI_CLASS_NAMES.get(value[:2], "Other / unknown class")
    return "Unknown class"


def _valid_hex_id(value: str, digits: int = 4) -> str | None:
    value = value.lower().removeprefix("0x")
    return value if re.fullmatch(rf"[0-9a-f]{{{digits}}}", value) else None


def scan_pci(sysfs_root: Path, deep: bool = False) -> list[dict[str, Any]]:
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
        vendor = _valid_hex_id(_read(device_path / "vendor"))
        device = _valid_hex_id(_read(device_path / "device"))
        subsystem_vendor = _valid_hex_id(_read(device_path / "subsystem_vendor"))
        subsystem_device = _valid_hex_id(_read(device_path / "subsystem_device"))
        raw_class = _read(device_path / "class")
        modalias = _read(device_path / "modalias")
        driver = _driver_name(device_path)
        module = _driver_module(device_path) if driver else None
        candidates = resolve_modalias(modalias) if deep and modalias else None
        results.append({
            "bus": "PCI", "id": entry.name,
            "vendor_id": vendor, "device_id": device,
            "subsystem_vendor_id": subsystem_vendor, "subsystem_device_id": subsystem_device,
            "revision": _read(device_path / "revision") or None,
            "class_id": raw_class.lower() or None,
            "class_name": _pci_class_name(raw_class),
            "driver": driver, "driver_module": module,
            "bound": driver is not None,
            "modalias_present": bool(modalias),
            "candidate_modules": candidates,
        })
    return results


def scan_usb(sysfs_root: Path, deep: bool = False) -> dict[str, Any]:
    """Summarize USB devices and interface bindings separately."""
    devices_dir = sysfs_root / "bus" / "usb" / "devices"
    device_count = interfaces = bound_interfaces = unbound_interfaces = 0
    device_details: list[dict[str, Any]] = []
    interface_details: list[dict[str, Any]] = []
    try:
        entries = sorted(devices_dir.iterdir(), key=lambda p: p.name)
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
            driver = _driver_name(resolved)
            modalias = _read(resolved / "modalias")
            if driver:
                bound_interfaces += 1
            else:
                unbound_interfaces += 1
            interface_details.append({
                "id": name,
                "parent_id": name.split(":", 1)[0],
                "driver": driver,
                "driver_module": _driver_module(resolved) if driver else None,
                "bound": driver is not None,
                "modalias_present": bool(modalias),
                "candidate_modules": resolve_modalias(modalias) if deep and modalias else None,
            })
        elif (resolved / "idVendor").exists() and (resolved / "idProduct").exists():
            device_count += 1
            device_details.append({
                "id": name,
                "vendor_id": _valid_hex_id(_read(resolved / "idVendor")),
                "product_id": _valid_hex_id(_read(resolved / "idProduct")),
                "manufacturer": _read(resolved / "manufacturer")[:120] or None,
                "product": _read(resolved / "product")[:120] or None,
                "serial_present": bool(_read(resolved / "serial")),
            })
    return {
        "devices": device_count, "interfaces": interfaces,
        "bound_interfaces": bound_interfaces, "unbound_interfaces": unbound_interfaces,
        "device_details": device_details, "interface_details": interface_details,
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
        "firmware_failure_count": len(firmware), "driver_probe_warning_count": len(driver),
        "firmware_events": firmware[-20:], "driver_events": driver[-20:],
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


def build_report(
    sysfs_root: Path = Path("/sys"),
    proc_root: Path = Path("/proc"),
    kernel_lines: Iterable[str] | None = None,
    journal_note: str | None = None,
    deep: bool = False,
    modules_root: Path = Path("/lib/modules"),
    module_audit: bool = False,
    kernel_security: bool = False,
    telemetry: bool = False,
) -> dict[str, Any]:
    sysfs_available = sysfs_root.is_dir() and (sysfs_root / "bus").is_dir()
    pci = scan_pci(sysfs_root, deep=deep) if sysfs_available else []
    usb = scan_usb(sysfs_root, deep=deep) if sysfs_available else {
        "devices": 0, "interfaces": 0, "bound_interfaces": 0, "unbound_interfaces": 0,
        "device_details": [], "interface_details": [],
    }
    modules = loaded_module_count(proc_root, sysfs_root)
    kernel_release = platform.release()
    modules_dir_exists = (modules_root / kernel_release).is_dir()

    if kernel_lines is None:
        kernel_lines, note = read_kernel_warnings()
        journal_note = journal_note or note
    log_summary = analyse_kernel_log(kernel_lines)
    compatibility = analyse_compatibility(pci, usb, kernel_release, deep=deep)
    module_report = audit_loaded_modules(proc_root, sysfs_root) if module_audit else None
    security_report = audit_kernel_security(proc_root, sysfs_root) if kernel_security else None
    telemetry_report = collect_telemetry(sysfs_root) if telemetry else None
    unbound_pci = [item for item in pci if not item["bound"] and item["modalias_present"]]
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
        status = "WARN" if warnings else ("INFO" if info else "OK")
    if not modules_dir_exists:
        info.append(f"kernel module directory for {kernel_release} was not found under {modules_root}")
        if status == "OK":
            status = "INFO"
    if journal_note:
        info.append(journal_note)
    if not pci and not usb["devices"] and sysfs_available:
        info.append("No PCI or USB devices were found; this can be normal in containers or virtual machines")
        if status == "OK":
            status = "INFO"
    if module_report:
        if module_report["status"] == "WARN" and status != "FAIL":
            status = "WARN"
            warnings.append("loaded module audit found unsigned or force-loaded module taint markers")
        elif module_report["status"] == "INFO" and status == "OK":
            status = "INFO"
    if security_report:
        if security_report["status"] == "WARN" and status != "FAIL":
            status = "WARN"
            warnings.append("kernel security audit found warning-level taint indicators")
        elif security_report["status"] == "INFO" and status == "OK":
            status = "INFO"
    alias_resolution = "enabled" if deep and shutil.which("modprobe") else ("unavailable" if deep else "not requested")

    return {
        "schema_version": 7, "application": "DriverLens", "version": "0.8.0",
        "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "system": {
            "kernel": kernel_release, "architecture": platform.machine(),
            "distribution": _distribution_name(), "kernel_modules_directory_found": modules_dir_exists,
        },
        "summary": {
            "status": status, "pci_devices": len(pci),
            "pci_bound": sum(1 for item in pci if item["bound"]), "pci_unbound": len(unbound_pci),
            "usb_devices": usb["devices"], "usb_interfaces": usb["interfaces"],
            "usb_interfaces_bound": usb["bound_interfaces"], "loaded_modules": modules,
            "firmware_warnings": log_summary["firmware_failure_count"],
            "driver_probe_warnings": log_summary["driver_probe_warning_count"],
            "compatibility_status": compatibility["status"],
            "module_audit_status": module_report["status"] if module_report else None,
            "modules_out_of_tree": module_report["summary"]["out_of_tree"] if module_report else None,
            "modules_unsigned": module_report["summary"]["unsigned"] if module_report else None,
            "kernel_security_status": security_report["status"] if security_report else None,
            "kernel_tainted": security_report["summary"]["tainted"] if security_report else None,
            "telemetry_status": telemetry_report["status"] if telemetry_report else None,
        },
        "diagnostics": {"deep_alias_resolution": alias_resolution, "sysfs_available": sysfs_available,
                        "modinfo_available": bool(shutil.which("modinfo")) if deep else False},
        "warnings": warnings, "info": info, "pci": pci, "usb": usb, "kernel_log": log_summary,
        "compatibility": compatibility, "module_audit": module_report, "kernel_security": security_report,
        "telemetry": telemetry_report,
        "notes": [
            "A device without a directly bound driver is not automatically broken.",
            "USB drivers are commonly bound to interfaces, not to the parent USB device.",
            "Candidate modules are hints from modprobe alias resolution, not proof that a driver will work.",
            "A kernel journal warning may be transient or unrelated to a currently used device.",
            "DriverLens is a diagnostic aid, not a definitive hardware certification tool.",
        ],
    }


def render_text(report: dict[str, Any], verbose: bool = False, color: bool = True) -> str:
    status = report["summary"]["status"]
    palette = {"OK": "\033[32m", "INFO": "\033[36m", "WARN": "\033[33m", "FAIL": "\033[31m"}
    reset = "\033[0m" if color else ""
    prefix = palette.get(status, "") if color else ""
    summary = report["summary"]
    lines = [
        f"DriverLens {report['version']} — Linux Driver Health Check", "=" * 52,
        f"Status: {prefix}{status}{reset}",
        f"System: {report['system']['distribution']} ({report['system']['architecture']})",
        f"Kernel: {report['system']['kernel']}", "", "DEVICE SUMMARY",
        f"  PCI: {summary['pci_bound']}/{summary['pci_devices']} devices bound to a driver",
        f"  USB: {summary['usb_devices']} devices; {summary['usb_interfaces_bound']}/{summary['usb_interfaces']} interfaces bound",
        f"  Loaded modules: {summary['loaded_modules'] if summary['loaded_modules'] is not None else 'unavailable'}",
        f"  Kernel module tree: {'found' if report['system']['kernel_modules_directory_found'] else 'not found'}",
        f"  Firmware warnings: {summary['firmware_warnings']}",
        f"  Driver-probe warnings: {summary['driver_probe_warnings']}",
    ]
    if report["warnings"]:
        lines.extend(["", "WARNINGS"])
        lines.extend(f"  ! {item}" for item in report["warnings"])
    if report["info"]:
        lines.extend(["", "NOTES"])
        lines.extend(f"  i {item}" for item in report["info"])
    compatibility = report.get("compatibility")
    if compatibility:
        comp_summary = compatibility["summary"]
        lines.extend(["", "DRIVER COMPATIBILITY", f"  Analysis: {compatibility['mode']} / Status: {compatibility['status']}"])
        lines.append(
            "  Devices: {total} total / {driver_bound} bound / {candidate_match} matching candidates / "
            "{kernel_mismatch} kernel mismatches / {no_alias_match} no alias match / "
            "{alias_unavailable} alias unavailable / {no_separate_driver_expected} bridge/core-managed / "
            "{not_assessed} not assessed".format(**comp_summary)
        )
        for recommendation in compatibility["recommendations"]:
            lines.append(f"  - {recommendation}")
    module_audit = report.get("module_audit")
    if module_audit:
        module_summary = module_audit["summary"]
        lines.extend(["", "LOADED MODULE AUDIT", f"  Status: {module_audit['status']}"])
        lines.append(
            "  Modules: {total} total / {inspected} inspected / {out_of_tree} out-of-tree / "
            "{unsigned} unsigned / {force_loaded} force-loaded / "
            "{taint_metadata_missing} without taint metadata".format(**module_summary)
        )
        for recommendation in module_audit["recommendations"]:
            lines.append(f"  - {recommendation}")
    kernel_security = report.get("kernel_security")
    if kernel_security:
        lines.extend(["", "KERNEL SECURITY AUDIT", f"  Status: {kernel_security['status']}"])
        lines.append(
            "  Secure Boot: {secure_boot} / Lockdown: {lockdown} / "
            "Module signature enforcement: {module_signature_enforcement} / "
            "Module loading disabled: {module_loading_disabled}".format(**kernel_security["summary"])
        )
        taint = kernel_security["kernel_taint"]
        lines.append(f"  Kernel taint: {taint['value'] if taint['value'] is not None else 'unavailable'}")
        for flag in taint.get("flags", []):
            lines.append(f"  - Taint {flag['letter']}: {flag['name']} — {flag['description']}")
        for recommendation in kernel_security["recommendations"]:
            lines.append(f"  - {recommendation}")
    telemetry = report.get("telemetry")
    if telemetry:
        tele_summary = telemetry["summary"]
        lines.extend(["", "HARDWARE TELEMETRY SNAPSHOT", f"  Status: {telemetry['status']} / Sampled: {telemetry['sampled_at']}"])
        lines.append(
            "  Sensors: {temperature_sensors} temperatures / {fan_sensors} fans / "
            "{power_sensors} power readings / {gpus} GPUs / {network_interfaces} network interfaces / "
            "{metrics_available} values".format(**tele_summary)
        )
        for item in telemetry["temperatures"]:
            lines.append(f"  Temperature {item['source']} / {item['label']}: {item['celsius']:.1f} °C")
        for item in telemetry["fans"]:
            lines.append(f"  Fan {item['source']} / {item['label']}: {item['rpm']} RPM")
        for item in telemetry["power"]:
            lines.append(f"  Power {item['source']} / {item['label']}: {item['watts']:.3f} W")
        for item in telemetry["gpus"]:
            values = []
            if item["driver"]:
                values.append(f"driver {item['driver']}")
            if item["busy_percent"] is not None:
                values.append(f"GPU load {item['busy_percent']}%")
            if item["vram_total_bytes"] is not None:
                used = item["vram_used_bytes"]
                values.append(f"VRAM {used if used is not None else 'unknown'}/{item['vram_total_bytes']} bytes")
            lines.append(f"  GPU {item['id']} [{item['vendor_id']}:{item['device_id']}] — " + (", ".join(values) or "no live metrics exported"))
        for item in telemetry["network"]:
            values = [f"state {item['operstate'] or 'unknown'}"]
            if item["carrier"] is not None:
                values.append(f"carrier {'yes' if item['carrier'] else 'no'}")
            if item["speed_mbps"] is not None:
                values.append(f"{item['speed_mbps']} Mbps")
            if item["duplex"]:
                values.append(f"{item['duplex']} duplex")
            lines.append(f"  Network {item['interface']}: " + ", ".join(values))
        for note in telemetry["notes"]:
            lines.append(f"  i {note}")
    comparison = report.get("comparison")
    if comparison:
        diff_summary = comparison["summary"]
        lines.extend(["", f"BASELINE COMPARISON — {comparison['status']}"])
        lines.append(
            "  Changes: {total_changes} total / PCI +{pci_added} -{pci_removed} "
            "(identity {pci_identity_changed}, driver {pci_driver_changed}) / "
            "USB +{usb_added} -{usb_removed} (identity {usb_identity_changed}) / "
            "USB interfaces +{usb_interface_added} -{usb_interface_removed} "
            "(driver {usb_interface_driver_changed}) / kernel {kernel_changed}".format(**diff_summary)
        )
        if diff_summary.get("modules_added") or diff_summary.get("modules_removed"):
            lines.append(f"  Loaded modules: +{diff_summary['modules_added']} / -{diff_summary['modules_removed']}")
        for change in comparison["changes"]:
            before = f" ({change['before']} → {change['after']})" if change.get("before") is not None or change.get("after") is not None else ""
            lines.append(f"  - {change['category']} {change['action']}: {change['id']}{before}")
        for note in comparison["limitations"]:
            lines.append(f"  i {note}")
    if verbose:
        if compatibility and compatibility["devices"]:
            lines.extend(["", "COMPATIBILITY DETAILS"])
            for item in compatibility["devices"]:
                label = f" ({item['label']})" if item.get("label") else ""
                lines.append(f"  {item['bus']} {item['id']}{label}: {item['status']} — {item['driver'] or 'unbound'}")
                for candidate in item.get("candidate_checks", []):
                    vermagic = candidate.get("vermagic") or "unavailable"
                    lines.append(f"    candidate {candidate['module']}: {candidate['status']} / vermagic: {vermagic}")
        lines.extend(["", "PCI DEVICES"])
        if not report["pci"]:
            lines.append("  No PCI devices found or sysfs unavailable")
        for item in report["pci"]:
            ids = f"{item['vendor_id'] or '????'}:{item['device_id'] or '????'}"
            driver = item["driver"] or "no direct driver binding"
            module = f" / module: {item['driver_module']}" if item["driver_module"] else ""
            candidates = item["candidate_modules"]
            candidate_text = f" / candidates: {', '.join(candidates) or 'none'}" if candidates is not None else ""
            lines.append(f"  {item['id']} [{ids}] {item['class_name']} — {driver}{module}{candidate_text}")
        lines.extend(["", "USB DEVICES / INTERFACES"])
        for item in report["usb"]["device_details"]:
            ids = f"{item['vendor_id'] or '????'}:{item['product_id'] or '????'}"
            product = f" — {item['product']}" if item["product"] else ""
            lines.append(f"  {item['id']} [{ids}]{product}")
        for item in report["usb"]["interface_details"]:
            binding = item["driver"] or "no direct driver binding"
            candidates = item["candidate_modules"]
            candidate_text = f" / candidates: {', '.join(candidates) or 'none'}" if candidates is not None else ""
            lines.append(f"  {item['id']} — {binding}{candidate_text}")
        if module_audit and module_audit["modules"]:
            lines.extend(["", "LOADED MODULE DETAILS"])
            for item in module_audit["modules"]:
                markers = ",".join(item["taint_markers"]) or ("none reported" if item["taint_metadata_available"] else "unknown")
                version = item["version"] or "version unavailable"
                source_version = f" / srcversion {item['srcversion']}" if item["srcversion"] else ""
                holders = ",".join(item["holders"]) or "none"
                lines.append(
                    f"  {item['name']} — {item['state']} / {item['size_bytes']} bytes / "
                    f"refcount {item['refcount']} / taint {markers} / {version}{source_version} / holders: {holders}"
                )
        if report["kernel_log"]["firmware_events"] or report["kernel_log"]["driver_events"]:
            lines.extend(["", "MATCHED KERNEL JOURNAL EVENTS"])
            for event in report["kernel_log"]["firmware_events"] + report["kernel_log"]["driver_events"]:
                lines.append(f"  {event}")
    lines.extend(["", "Read-only scan. DriverLens does not install, remove, or modify drivers."])
    return "\n".join(lines)


def render_html(report: dict[str, Any]) -> str:
    """Render a self-contained, escaped HTML diagnostic report."""
    esc = lambda value: html.escape(str(value if value is not None else "—"), quote=True)
    status = report["summary"]["status"]
    pci_rows = "".join(
        "<tr>" + "".join(f"<td>{esc(value)}</td>" for value in (
            item["id"], f"{item['vendor_id'] or '????'}:{item['device_id'] or '????'}",
            item["class_name"], item["driver"] or "Unbound", item["driver_module"] or "—",
        )) + "</tr>"
        for item in report["pci"]
    ) or '<tr><td colspan="5">No PCI devices found</td></tr>'
    usb_rows = "".join(
        "<tr>" + "".join(f"<td>{esc(value)}</td>" for value in (
            item["id"], f"{item['vendor_id'] or '????'}:{item['product_id'] or '????'}", item["product"] or "—",
        )) + "</tr>" for item in report["usb"]["device_details"]
    ) or '<tr><td colspan="3">No USB devices found</td></tr>'
    warning_list = "".join(f"<li>{esc(item)}</li>" for item in report["warnings"]) or "<li>None detected</li>"
    info_list = "".join(f"<li>{esc(item)}</li>" for item in report["info"]) or "<li>None</li>"
    summary = report["summary"]
    compatibility = report.get("compatibility", {})
    compatibility_rows = "".join(
        "<tr>" + "".join(f"<td>{esc(value)}</td>" for value in (
            item.get("bus"), item.get("id"), item.get("status"), item.get("driver") or "Unbound",
            ", ".join(candidate.get("module", "") + ":" + candidate.get("status", "") for candidate in item.get("candidate_checks", [])) or "—",
        )) + "</tr>"
        for item in compatibility.get("devices", [])
    ) or '<tr><td colspan="5">No compatibility details available</td></tr>'
    compatibility_recommendations = "".join(
        f"<li>{esc(item)}</li>" for item in compatibility.get("recommendations", [])
    ) or "<li>None</li>"
    module_audit = report.get("module_audit")
    module_audit_section = ""
    if module_audit:
        module_summary = module_audit.get("summary", {})
        module_rows = "".join(
            "<tr>" + "".join(f"<td>{esc(value)}</td>" for value in (
                item.get("name"), item.get("state"), item.get("size_bytes"),
                item.get("version") or "—", item.get("srcversion") or "—",
                (item.get("taint_flags") or "none reported") if item.get("taint_metadata_available") else "unknown",
                ", ".join(item.get("holders", [])) or "—",
            )) + "</tr>"
            for item in module_audit.get("modules", [])
        ) or '<tr><td colspan="7">No loaded modules available</td></tr>'
        module_recommendations = "".join(
            f"<li>{esc(item)}</li>" for item in module_audit.get("recommendations", [])
        ) or "<li>None</li>"
        module_audit_section = f'''<section class="card"><h2>Loaded module audit — {esc(module_audit.get("status", "INFO"))}</h2>
<p>{module_summary.get("total", 0)} loaded · {module_summary.get("out_of_tree", 0)} out-of-tree · {module_summary.get("unsigned", 0)} unsigned · {module_summary.get("force_loaded", 0)} force-loaded · {module_summary.get("taint_metadata_missing", 0)} without taint metadata</p>
<table><thead><tr><th>Module</th><th>State</th><th>Size</th><th>Version</th><th>Source version</th><th>Taint</th><th>Holders</th></tr></thead><tbody>{module_rows}</tbody></table><ul>{module_recommendations}</ul></section>'''
    kernel_security = report.get("kernel_security")
    kernel_security_section = ""
    if kernel_security:
        sec_summary = kernel_security.get("summary", {})
        taint_flags = kernel_security.get("kernel_taint", {}).get("flags", [])
        taint_rows = "".join(
            f"<tr><td>{esc(flag.get('letter'))}</td><td>{esc(flag.get('name'))}</td><td>{esc(flag.get('description'))}</td><td>{esc(flag.get('severity'))}</td></tr>"
            for flag in taint_flags
        ) or '<tr><td colspan="4">No known taint flags</td></tr>'
        sec_recommendations = "".join(
            f"<li>{esc(item)}</li>" for item in kernel_security.get("recommendations", [])
        ) or "<li>None</li>"
        kernel_security_section = f'''<section class="card"><h2>Kernel security audit — {esc(kernel_security.get("status", "INFO"))}</h2>
<p>Secure Boot: {esc(sec_summary.get("secure_boot"))} · Lockdown: {esc(sec_summary.get("lockdown"))} · Module signature enforcement: {esc(sec_summary.get("module_signature_enforcement"))} · Module loading disabled: {esc(sec_summary.get("module_loading_disabled"))}</p>
<p>Kernel taint value: {esc(kernel_security.get("kernel_taint", {}).get("value"))}</p>
<table><thead><tr><th>Flag</th><th>Indicator</th><th>Meaning</th><th>Severity</th></tr></thead><tbody>{taint_rows}</tbody></table><ul>{sec_recommendations}</ul></section>'''
    telemetry = report.get("telemetry")
    telemetry_section = ""
    if telemetry:
        tele_summary = telemetry.get("summary", {})
        temperature_rows = "".join(
            f"<tr><td>{esc(item.get('source'))}</td><td>{esc(item.get('label'))}</td><td>{esc(item.get('celsius'))} °C</td></tr>"
            for item in telemetry.get("temperatures", [])
        ) or '<tr><td colspan="3">No temperature sensors exposed</td></tr>'
        fan_rows = "".join(
            f"<tr><td>{esc(item.get('source'))}</td><td>{esc(item.get('label'))}</td><td>{esc(item.get('rpm'))} RPM</td></tr>"
            for item in telemetry.get("fans", [])
        ) or '<tr><td colspan="3">No fan sensors exposed</td></tr>'
        gpu_rows = "".join(
            f"<tr><td>{esc(item.get('id'))}</td><td>{esc(item.get('vendor_id'))}:{esc(item.get('device_id'))}</td><td>{esc(item.get('driver'))}</td><td>{esc(item.get('busy_percent')) if item.get('busy_percent') is not None else '—'}</td><td>{esc(item.get('vram_used_bytes')) if item.get('vram_used_bytes') is not None else '—'} / {esc(item.get('vram_total_bytes')) if item.get('vram_total_bytes') is not None else '—'}</td></tr>"
            for item in telemetry.get("gpus", [])
        ) or '<tr><td colspan="5">No GPU device exposed</td></tr>'
        network_rows = "".join(
            f"<tr><td>{esc(item.get('interface'))}</td><td>{esc(item.get('operstate'))}</td><td>{esc(item.get('carrier'))}</td><td>{esc(item.get('speed_mbps'))}</td><td>{esc(item.get('duplex'))}</td></tr>"
            for item in telemetry.get("network", [])
        ) or '<tr><td colspan="5">No non-loopback network interfaces exposed</td></tr>'
        tele_notes = "".join(f"<li>{esc(item)}</li>" for item in telemetry.get("notes", []))
        telemetry_section = f'''<section class="card"><h2>Hardware telemetry snapshot — {esc(telemetry.get("status"))}</h2>
<p>One-time sample: {esc(telemetry.get("sampled_at"))}. This is not continuous monitoring or a benchmark.</p>
<div class="grid"><div class="metric"><b>{tele_summary.get('temperature_sensors', 0)}</b><span>Temperature sensors</span></div><div class="metric"><b>{tele_summary.get('fan_sensors', 0)}</b><span>Fan sensors</span></div><div class="metric"><b>{tele_summary.get('gpus', 0)}</b><span>GPUs</span></div><div class="metric"><b>{tele_summary.get('network_interfaces', 0)}</b><span>Network interfaces</span></div></div>
<h3>Temperatures</h3><table><thead><tr><th>Source</th><th>Sensor</th><th>Reading</th></tr></thead><tbody>{temperature_rows}</tbody></table>
<h3>Fans</h3><table><thead><tr><th>Source</th><th>Sensor</th><th>Reading</th></tr></thead><tbody>{fan_rows}</tbody></table>
<h3>GPUs</h3><table><thead><tr><th>Device</th><th>Vendor:Device</th><th>Driver</th><th>Load %</th><th>VRAM used / total (bytes)</th></tr></thead><tbody>{gpu_rows}</tbody></table>
<h3>Network interfaces</h3><table><thead><tr><th>Interface</th><th>State</th><th>Carrier</th><th>Speed Mbps</th><th>Duplex</th></tr></thead><tbody>{network_rows}</tbody></table><ul>{tele_notes}</ul></section>'''
    comparison = report.get("comparison")
    comparison_section = ""
    if comparison:
        diff_summary = comparison.get("summary", {})
        change_rows = "".join(
            "<tr>" + "".join(f"<td>{esc(value)}</td>" for value in (
                item.get("category"), item.get("action"), item.get("id"),
                item.get("before") or "—", item.get("after") or "—",
            )) + "</tr>" for item in comparison.get("changes", [])
        ) or '<tr><td colspan="5">No inventory or driver changes detected</td></tr>'
        limitations = "".join(f"<li>{esc(item)}</li>" for item in comparison.get("limitations", []))
        comparison_section = f'''<section class="card"><h2>Baseline comparison — {esc(comparison.get("status"))}</h2>
<p>{diff_summary.get('total_changes', 0)} detected changes · baseline version {esc(comparison.get('baseline_version'))} · captured {esc(comparison.get('baseline_generated_at'))}</p>
<div class="grid"><div class="metric"><b>{diff_summary.get('pci_added', 0)}/{diff_summary.get('pci_removed', 0)}</b><span>PCI added / removed</span></div><div class="metric"><b>{diff_summary.get('pci_driver_changed', 0)}</b><span>PCI driver changes</span></div><div class="metric"><b>{diff_summary.get('usb_added', 0)}/{diff_summary.get('usb_removed', 0)}</b><span>USB added / removed</span></div><div class="metric"><b>{diff_summary.get('modules_added', 0)}/{diff_summary.get('modules_removed', 0)}</b><span>Modules added / removed</span></div></div>
<table><thead><tr><th>Area</th><th>Change</th><th>Identifier</th><th>Before</th><th>After</th></tr></thead><tbody>{change_rows}</tbody></table><ul>{limitations}</ul></section>'''
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>DriverLens {esc(report['version'])} report</title>
<style>
:root{{color-scheme:dark;--bg:#0b1020;--panel:#121a2d;--line:#26334d;--text:#e7edf8;--muted:#a7b3c8;--accent:#71b7ff}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,sans-serif}}
main{{max-width:1000px;margin:32px auto;padding:0 18px}}header,.card{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:20px;margin-bottom:16px}}
h1{{margin:0;font-size:28px}}h2{{font-size:17px;margin:0 0 12px}}p,.muted{{color:var(--muted)}}.status{{display:inline-block;padding:4px 12px;border-radius:99px;background:#20334b;color:var(--accent);font-weight:700}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}}.metric{{padding:12px;border:1px solid var(--line);border-radius:10px}}.metric b{{display:block;font-size:24px}}table{{width:100%;border-collapse:collapse;display:block;overflow-x:auto}}td,th{{text-align:left;padding:9px;border-bottom:1px solid var(--line);white-space:nowrap}}th{{color:var(--muted)}}li{{margin:5px 0}}footer{{color:var(--muted);font-size:12px;margin:22px 4px}}
</style></head><body><main>
<header><h1>DriverLens {esc(report['version'])}</h1><p>Linux Driver Health Report · {esc(report['generated_at'])}</p><span class="status">{esc(status)}</span><p>{esc(report['system']['distribution'])} · Kernel {esc(report['system']['kernel'])} · {esc(report['system']['architecture'])}</p></header>
<section class="card"><h2>Device summary</h2><div class="grid">
<div class="metric"><b>{summary['pci_bound']}/{summary['pci_devices']}</b><span>PCI bound</span></div>
<div class="metric"><b>{summary['usb_devices']}</b><span>USB devices</span></div>
<div class="metric"><b>{summary['usb_interfaces_bound']}/{summary['usb_interfaces']}</b><span>USB interfaces bound</span></div>
<div class="metric"><b>{esc(summary['loaded_modules'])}</b><span>Loaded modules</span></div>
<div class="metric"><b>{summary['firmware_warnings']}</b><span>Firmware warnings</span></div>
<div class="metric"><b>{summary['driver_probe_warnings']}</b><span>Driver probe warnings</span></div>
</div></section>
<section class="card"><h2>PCI devices</h2><table><thead><tr><th>Address</th><th>Vendor:Device</th><th>Class</th><th>Driver</th><th>Module</th></tr></thead><tbody>{pci_rows}</tbody></table></section>
<section class="card"><h2>USB devices</h2><table><thead><tr><th>Bus ID</th><th>Vendor:Product</th><th>Product</th></tr></thead><tbody>{usb_rows}</tbody></table></section>
<section class="card"><h2>Driver compatibility — {esc(compatibility.get('status', 'INFO'))}</h2>
<p>Mode: {esc(compatibility.get('mode', 'basic'))}. Candidate matches are evidence only, not a guarantee of functionality.</p>
<table><thead><tr><th>Bus</th><th>Device</th><th>Assessment</th><th>Bound driver</th><th>Candidate checks</th></tr></thead><tbody>{compatibility_rows}</tbody></table>
<ul>{compatibility_recommendations}</ul></section>
{module_audit_section}
{kernel_security_section}
{telemetry_section}
{comparison_section}
<section class="card"><h2>Warnings</h2><ul>{warning_list}</ul></section>
<section class="card"><h2>Information</h2><ul>{info_list}</ul></section>
<footer>Read-only diagnostic report. A missing direct driver binding is not automatically a fault. Review this report before sharing hardware identifiers.</footer>
</main></body></html>'''
