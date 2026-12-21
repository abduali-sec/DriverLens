"""Safe comparison of saved DriverLens reports and current inventory snapshots."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MAX_BASELINE_BYTES = 5 * 1024 * 1024
MAX_CHANGES = 100


class BaselineError(ValueError):
    """Raised when a baseline is missing, too large, malformed or incompatible."""


def load_baseline(path: Path) -> dict[str, Any]:
    """Load a bounded JSON report and validate the minimum comparison contract."""
    path = path.expanduser()
    try:
        if not path.is_file():
            raise BaselineError("baseline report is not a regular file")
        with path.open("rb") as handle:
            raw_bytes = handle.read(MAX_BASELINE_BYTES + 1)
        if len(raw_bytes) > MAX_BASELINE_BYTES:
            raise BaselineError(f"baseline report exceeds the {MAX_BASELINE_BYTES // (1024 * 1024)} MiB size limit")
        raw = raw_bytes.decode("utf-8")
    except BaselineError:
        raise
    except (OSError, UnicodeError) as exc:
        raise BaselineError(f"cannot read baseline report: {exc}") from exc

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise BaselineError(f"baseline is not valid JSON (line {exc.lineno}, column {exc.colno})") from exc
    except RecursionError as exc:
        raise BaselineError("baseline JSON nesting is too deep") from exc
    if not isinstance(data, dict):
        raise BaselineError("baseline JSON root must be an object")
    if data.get("application") != "DriverLens":
        raise BaselineError("baseline was not created by DriverLens")
    schema = data.get("schema_version")
    if not isinstance(schema, int) or isinstance(schema, bool) or schema < 1:
        raise BaselineError("baseline has no valid report schema version")
    if not isinstance(data.get("system"), dict) or not isinstance(data.get("system", {}).get("kernel"), str):
        raise BaselineError("baseline is missing system/kernel information")
    if not isinstance(data.get("pci", []), list):
        raise BaselineError("baseline PCI inventory is malformed")
    usb = data.get("usb", {})
    if not isinstance(usb, dict) or not isinstance(usb.get("device_details", []), list) or not isinstance(usb.get("interface_details", []), list):
        raise BaselineError("baseline USB inventory is malformed")
    module_audit = data.get("module_audit")
    if module_audit is not None and (not isinstance(module_audit, dict) or not isinstance(module_audit.get("modules", []), list)):
        raise BaselineError("baseline module audit is malformed")
    return data


def _safe_text(value: Any, limit: int = 128) -> str | None:
    if not isinstance(value, str):
        return None
    clean = "".join(ch for ch in value if ord(ch) >= 32 and ord(ch) != 127)
    clean = clean.strip()
    return clean[:limit] if clean else None


def _indexed(items: list[Any]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        key = _safe_text(item.get("id") or item.get("name"))
        if key and key not in result:
            result[key] = item
    return result


def compare_reports(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compare hardware identity/bindings, kernel version and optionally loaded modules.

    Sensor readings and transient health warnings are deliberately excluded: they
    fluctuate and should not be treated as permanent hardware configuration drift.
    """
    changes: list[dict[str, Any]] = []
    counts = {
        "pci_added": 0, "pci_removed": 0, "pci_driver_changed": 0, "pci_identity_changed": 0,
        "usb_added": 0, "usb_removed": 0, "usb_identity_changed": 0, "usb_interface_added": 0,
        "usb_interface_removed": 0, "usb_interface_driver_changed": 0,
        "modules_added": 0, "modules_removed": 0, "kernel_changed": 0,
    }
    omitted = 0

    def add(category: str, action: str, identifier: str, before: Any = None, after: Any = None) -> None:
        nonlocal omitted
        counts_key = f"{category}_{action}"
        if counts_key in counts:
            counts[counts_key] += 1
        record = {
            "category": _safe_text(category) or "unknown",
            "action": _safe_text(action) or "unknown",
            "id": _safe_text(identifier) or "unknown",
            "before": _safe_text(before), "after": _safe_text(after),
        }
        if len(changes) < MAX_CHANGES:
            changes.append(record)
        else:
            omitted += 1

    old_pci = _indexed(baseline.get("pci", []))
    new_pci = _indexed(current.get("pci", []))
    for key in sorted(new_pci.keys() - old_pci.keys()):
        item = new_pci[key]
        add("pci", "added", key, None, f"{_safe_text(item.get('vendor_id')) or '????'}:{_safe_text(item.get('device_id')) or '????'}")
    for key in sorted(old_pci.keys() - new_pci.keys()):
        item = old_pci[key]
        add("pci", "removed", key, f"{_safe_text(item.get('vendor_id')) or '????'}:{_safe_text(item.get('device_id')) or '????'}", None)
    for key in sorted(old_pci.keys() & new_pci.keys()):
        old, new = old_pci[key], new_pci[key]
        old_identity = (old.get("vendor_id"), old.get("device_id"), old.get("subsystem_vendor_id"), old.get("subsystem_device_id"))
        new_identity = (new.get("vendor_id"), new.get("device_id"), new.get("subsystem_vendor_id"), new.get("subsystem_device_id"))
        if old_identity != new_identity:
            add("pci", "identity_changed", key, ":".join(_safe_text(x) or "?" for x in old_identity[:2]), ":".join(_safe_text(x) or "?" for x in new_identity[:2]))
        old_binding = (old.get("driver"), old.get("driver_module"))
        new_binding = (new.get("driver"), new.get("driver_module"))
        if old_binding != new_binding:
            old_label = _safe_text(old.get("driver")) or "unbound"
            new_label = _safe_text(new.get("driver")) or "unbound"
            old_module = _safe_text(old.get("driver_module"))
            new_module = _safe_text(new.get("driver_module"))
            if old_module:
                old_label += f" / module {old_module}"
            if new_module:
                new_label += f" / module {new_module}"
            add("pci", "driver_changed", key, old_label, new_label)

    old_usb = baseline.get("usb", {})
    new_usb = current.get("usb", {})
    old_devices = _indexed(old_usb.get("device_details", []))
    new_devices = _indexed(new_usb.get("device_details", []))
    for key in sorted(new_devices.keys() - old_devices.keys()):
        item = new_devices[key]
        add("usb", "added", key, None, f"{_safe_text(item.get('vendor_id')) or '????'}:{_safe_text(item.get('product_id')) or '????'}")
    for key in sorted(old_devices.keys() - new_devices.keys()):
        item = old_devices[key]
        add("usb", "removed", key, f"{_safe_text(item.get('vendor_id')) or '????'}:{_safe_text(item.get('product_id')) or '????'}", None)
    for key in sorted(old_devices.keys() & new_devices.keys()):
        old, new = old_devices[key], new_devices[key]
        old_identity = (old.get("vendor_id"), old.get("product_id"))
        new_identity = (new.get("vendor_id"), new.get("product_id"))
        if old_identity != new_identity:
            add("usb", "identity_changed", key, ":".join(_safe_text(x) or "?" for x in old_identity), ":".join(_safe_text(x) or "?" for x in new_identity))

    old_ifaces = _indexed(old_usb.get("interface_details", []))
    new_ifaces = _indexed(new_usb.get("interface_details", []))
    for key in sorted(new_ifaces.keys() - old_ifaces.keys()):
        add("usb_interface", "added", key)
    for key in sorted(old_ifaces.keys() - new_ifaces.keys()):
        add("usb_interface", "removed", key)
    for key in sorted(old_ifaces.keys() & new_ifaces.keys()):
        old_driver = _safe_text(old_ifaces[key].get("driver")) or "unbound"
        new_driver = _safe_text(new_ifaces[key].get("driver")) or "unbound"
        if old_driver != new_driver:
            add("usb_interface", "driver_changed", key, old_driver, new_driver)

    old_kernel = _safe_text(baseline.get("system", {}).get("kernel"))
    new_kernel = _safe_text(current.get("system", {}).get("kernel"))
    if old_kernel and new_kernel and old_kernel != new_kernel:
        add("kernel", "changed", "running-kernel", old_kernel, new_kernel)

    old_audit = baseline.get("module_audit")
    new_audit = current.get("module_audit")
    modules_compared = isinstance(old_audit, dict) and isinstance(new_audit, dict)
    if modules_compared:
        old_modules = _indexed(old_audit.get("modules", []))
        new_modules = _indexed(new_audit.get("modules", []))
        for name in sorted(new_modules.keys() - old_modules.keys()):
            add("modules", "added", name)
        for name in sorted(old_modules.keys() - new_modules.keys()):
            add("modules", "removed", name)

    total_changes = sum(counts.values())
    return {
        "status": "CHANGED" if total_changes else "UNCHANGED",
        "baseline_version": _safe_text(baseline.get("version"), 32) or "unknown",
        "baseline_generated_at": _safe_text(baseline.get("generated_at"), 64) or "unknown",
        "current_generated_at": _safe_text(current.get("generated_at"), 64) or "unknown",
        "modules_compared": modules_compared,
        "summary": counts | {"total_changes": total_changes, "reported_changes": len(changes), "omitted_changes": omitted},
        "changes": changes,
        "limitations": [
            "Hardware paths such as PCI addresses and USB bus paths can change after reboot or reconnection.",
            "Sensor readings, network traffic and transient kernel warnings are not compared.",
            "Loaded modules are compared only when both reports include the optional module audit.",
            "A detected difference is a configuration change to investigate, not proof of a fault or attack.",
        ],
    }
