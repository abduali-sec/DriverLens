"""Conservative, read-only driver compatibility analysis."""
from __future__ import annotations

import shutil
import subprocess
from typing import Any

from .core_safety import SAFE_MODULE_NAME


def inspect_module_vermagic(module_name: str, kernel_release: str, timeout: float = 2.0) -> dict[str, Any]:
    """Read a candidate module's vermagic and compare its kernel release.

    This never loads a module. Missing modinfo or unavailable metadata is
    reported as UNVERIFIED rather than as an incompatibility.
    """
    if not SAFE_MODULE_NAME.fullmatch(module_name or ""):
        return {
            "module": module_name,
            "status": "UNVERIFIED",
            "vermagic": None,
            "reason": "module name did not pass validation",
        }

    modinfo = shutil.which("modinfo")
    if not modinfo:
        return {
            "module": module_name,
            "status": "UNVERIFIED",
            "vermagic": None,
            "reason": "modinfo is not installed",
        }

    try:
        result = subprocess.run(
            [modinfo, "-F", "vermagic", module_name],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {
            "module": module_name,
            "status": "UNVERIFIED",
            "vermagic": None,
            "reason": "modinfo could not inspect the module",
        }

    value = result.stdout.strip().split()
    if result.returncode != 0 or not value:
        return {
            "module": module_name,
            "status": "UNVERIFIED",
            "vermagic": None,
            "reason": "module metadata is unavailable",
        }

    vermagic = value[0]
    return {
        "module": module_name,
        "status": "MATCH" if vermagic == kernel_release else "MISMATCH",
        "vermagic": vermagic,
        "reason": None,
    }


def analyse_compatibility(
    pci_devices: list[dict[str, Any]],
    usb_data: dict[str, Any],
    kernel_release: str,
    deep: bool,
) -> dict[str, Any]:
    """Evaluate driver binding and optional module alias/vermagic evidence.

    A candidate match is only a hint that the kernel's alias database and
    module metadata line up. It is not proof that hardware works correctly.
    """
    devices: list[dict[str, Any]] = []
    module_cache: dict[str, dict[str, Any]] = {}

    def inspect_device(
        bus: str,
        identifier: str,
        driver: str | None,
        driver_module: str | None,
        modalias_present: bool,
        candidates: list[str] | None,
        label: str | None = None,
        class_id: str | None = None,
    ) -> None:
        row: dict[str, Any] = {
            "bus": bus,
            "id": identifier,
            "label": label,
            "driver": driver,
            "driver_module": driver_module,
            "status": None,
            "severity": None,
            "candidate_checks": [],
            "recommendation": None,
        }

        if driver:
            row.update(
                status="DRIVER_BOUND",
                severity="OK",
                recommendation="A driver is attached. Test the device's actual functions; binding alone is not a full functional test.",
            )
        elif bus == "PCI" and str(class_id or "").lower().removeprefix("0x").startswith("06"):
            row.update(
                status="NO_SEPARATE_DRIVER_EXPECTED",
                severity="INFO",
                recommendation="PCI bridge devices are often managed by the kernel's PCI core and may not need a separate loadable driver. Check actual chipset and bus functionality rather than treating an absent binding as a fault.",
            )
        elif not modalias_present:
            row.update(
                status="NO_MODALIAS",
                severity="INFO",
                recommendation="No device modalias is exposed. Check device-specific documentation if functionality is missing.",
            )
        elif not deep:
            row.update(
                status="NOT_ASSESSED",
                severity="INFO",
                recommendation="Run `driverlens --compatibility` to resolve candidate modules and inspect their kernel vermagic.",
            )
        elif candidates is None:
            row.update(
                status="ALIAS_UNAVAILABLE",
                severity="INFO",
                recommendation="Alias resolution was unavailable. Check that modprobe (provided by kmod) and the running kernel's module index are available; this is not evidence of an unsupported device.",
            )
        elif not candidates:
            row.update(
                status="NO_ALIAS_MATCH",
                severity="WARN",
                recommendation="No installed module alias matched this device. Check kernel configuration, vendor support and current-boot logs; do not force-load an arbitrary module.",
            )
        else:
            checks = []
            for module in candidates[:16]:
                if module not in module_cache:
                    if len(module_cache) >= 64:
                        module_cache[module] = {
                            "module": module,
                            "status": "UNVERIFIED",
                            "vermagic": None,
                            "reason": "per-scan module inspection limit reached",
                        }
                    else:
                        module_cache[module] = inspect_module_vermagic(module, kernel_release)
                checks.append(module_cache[module])
            row["candidate_checks"] = checks
            matching = [item for item in checks if item["status"] == "MATCH"]
            mismatched = [item for item in checks if item["status"] == "MISMATCH"]
            if matching:
                row.update(
                    status="CANDIDATE_MATCH",
                    severity="INFO",
                    recommendation="A candidate module matches the running kernel's vermagic. It is not currently bound; inspect firmware and kernel logs before considering further action.",
                )
            elif mismatched:
                row.update(
                    status="KERNEL_MISMATCH",
                    severity="WARN",
                    recommendation="Candidate module vermagic differs from the running kernel. Use a driver built for this kernel or rebuild the out-of-tree module; do not force-load it.",
                )
            else:
                row.update(
                    status="CANDIDATE_UNVERIFIED",
                    severity="INFO",
                    recommendation="A modalias candidate exists, but its kernel compatibility could not be verified because module metadata is unavailable.",
                )
        devices.append(row)

    for item in pci_devices:
        label = item.get("class_name")
        inspect_device(
            "PCI",
            str(item.get("id", "unknown")),
            item.get("driver"),
            item.get("driver_module"),
            bool(item.get("modalias_present")),
            item.get("candidate_modules"),
            label,
            item.get("class_id"),
        )

    for item in usb_data.get("interface_details", []):
        inspect_device(
            "USB",
            str(item.get("id", "unknown")),
            item.get("driver"),
            item.get("driver_module"),
            bool(item.get("modalias_present")),
            item.get("candidate_modules"),
            f"USB interface {item.get('parent_id', '')}".strip(),
        )

    counts = {
        "total": len(devices),
        "driver_bound": sum(1 for item in devices if item["status"] == "DRIVER_BOUND"),
        "candidate_match": sum(1 for item in devices if item["status"] == "CANDIDATE_MATCH"),
        "candidate_unverified": sum(1 for item in devices if item["status"] == "CANDIDATE_UNVERIFIED"),
        "kernel_mismatch": sum(1 for item in devices if item["status"] == "KERNEL_MISMATCH"),
        "no_alias_match": sum(1 for item in devices if item["status"] == "NO_ALIAS_MATCH"),
        "alias_unavailable": sum(1 for item in devices if item["status"] == "ALIAS_UNAVAILABLE"),
        "no_separate_driver_expected": sum(1 for item in devices if item["status"] == "NO_SEPARATE_DRIVER_EXPECTED"),
        "not_assessed": sum(1 for item in devices if item["status"] in {"NOT_ASSESSED", "NO_MODALIAS"}),
    }
    if not devices:
        status = "INFO"
    elif counts["kernel_mismatch"] or counts["no_alias_match"]:
        status = "WARN"
    elif counts["candidate_match"] or counts["candidate_unverified"] or counts["alias_unavailable"] or counts["no_separate_driver_expected"] or counts["not_assessed"]:
        status = "INFO"
    else:
        status = "OK"

    recommendations = []
    if counts["kernel_mismatch"]:
        recommendations.append(
            "At least one candidate module has a vermagic mismatch. Install a matching kernel module package or rebuild the external module for the running kernel."
        )
    if counts["no_alias_match"]:
        recommendations.append(
            "At least one unbound device has no module alias match. This can be normal for unsupported, special-purpose or built-in devices; check vendor and distribution documentation."
        )
    if counts["no_separate_driver_expected"]:
        recommendations.append(
            "Some unbound PCI bridge-class devices are commonly managed by the kernel PCI core and may not need a separate loadable module. Verify real bus/chipset operation rather than installing a random driver."
        )
    if counts["alias_unavailable"]:
        recommendations.append(
            "Alias resolution could not run for some devices. Check whether the kmod utilities and the running kernel's module index are available."
        )
    if counts["candidate_match"]:
        recommendations.append(
            "Some unbound devices have candidate modules matching the running kernel. A match does not prove the driver is suitable or that the device will work; review logs and device documentation."
        )
    if counts["driver_bound"]:
        recommendations.append(
            "Bound devices have an attached driver. Confirm real functionality (for example Wi-Fi connectivity, audio output or display acceleration) separately."
        )
    if not recommendations and not devices:
        recommendations.append("No PCI/USB device or interface entries were available to assess. This can be normal in containers or minimal virtual machines.")
    elif not recommendations:
        recommendations.append("No compatibility concern was identified from the available read-only evidence.")

    return {
        "mode": "deep" if deep else "basic",
        "status": status,
        "summary": counts,
        "devices": devices,
        "recommendations": recommendations,
        "limitations": [
            "A modalias match only identifies a candidate; it does not prove the driver is suitable or functional.",
            "A bound driver does not guarantee every device feature works.",
            "Built-in drivers may not appear in modinfo output or have a loadable module file.",
            "An unbound device or missing alias is not automatically defective; some devices need no separate driver.",
            "Missing modprobe or module indexes prevent alias analysis; they are reported as unavailable, not as incompatibility.",
            "PCI bridge-class devices are often handled by kernel core code and may not need a separate module.",
            "DriverLens never loads, unloads, installs, removes, binds or blacklists drivers.",
        ],
    }
