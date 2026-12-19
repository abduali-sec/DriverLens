"""Read-only kernel security posture checks for Linux."""
from __future__ import annotations

from pathlib import Path
from typing import Any


# Values are bit positions from Linux's documented kernel taint interface.
# Keep unknown bits so newer kernels and vendor extensions are not hidden.
TAINT_FLAGS = (
    (0, "P", "PROPRIETARY_MODULE", "A proprietary-license module was loaded.", "INFO"),
    (1, "F", "FORCE_LOADED", "A module was force-loaded, bypassing normal checks.", "WARN"),
    (2, "S", "OUT_OF_SPEC_SYSTEM", "The kernel detected an out-of-specification system condition.", "INFO"),
    (3, "R", "FORCE_UNLOADED", "A module was force-unloaded.", "INFO"),
    (4, "M", "MACHINE_CHECK", "The processor reported a Machine Check Exception.", "WARN"),
    (5, "B", "BAD_PAGE", "A bad page or unexpected page flags were reported.", "WARN"),
    (6, "U", "USERSPACE_TAINT", "Userspace explicitly requested a kernel taint.", "INFO"),
    (7, "D", "KERNEL_OOPS_OR_BUG", "The kernel recorded an Oops or BUG condition.", "WARN"),
    (8, "A", "ACPI_OVERRIDE", "An ACPI table was overridden.", "INFO"),
    (9, "W", "KERNEL_WARNING", "The kernel issued a warning.", "WARN"),
    (10, "C", "STAGING_DRIVER", "A staging driver was loaded.", "INFO"),
    (11, "I", "FIRMWARE_WORKAROUND", "A platform firmware workaround was applied.", "INFO"),
    (12, "O", "OUT_OF_TREE_MODULE", "An externally-built module was loaded.", "INFO"),
    (13, "E", "UNSIGNED_MODULE", "An unsigned module was loaded.", "WARN"),
    (14, "L", "SOFT_LOCKUP", "A soft lockup was detected.", "WARN"),
    (15, "K", "LIVEPATCH", "The kernel has been live-patched.", "INFO"),
    (16, "X", "AUXILIARY_TAINT", "An auxiliary distribution-defined taint is set.", "INFO"),
    (17, "T", "RANDSTRUCT", "The kernel was built with struct randomization.", "INFO"),
)


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def _read_boolean_sysctl(path: Path) -> dict[str, Any]:
    raw = _read_text(path)
    if raw not in {"0", "1"}:
        return {"value": None, "raw": raw, "status": "UNKNOWN"}
    value = raw == "1"
    return {"value": value, "raw": raw, "status": "ENABLED" if value else "DISABLED"}


def _secure_boot(sysfs_root: Path) -> dict[str, Any]:
    efi_root = sysfs_root / "firmware/efi"
    if not efi_root.is_dir():
        return {
            "enabled": None, "status": "NOT_APPLICABLE", "source": None,
            "detail": "EFI firmware interface is not exposed; this may be a legacy-boot system or a restricted environment.",
        }
    efivars = efi_root / "efivars"
    if not efivars.is_dir():
        return {
            "enabled": None, "status": "UNKNOWN", "source": None,
            "detail": "EFI is exposed but efivarfs is not available or readable.",
        }
    try:
        candidates = sorted(efivars.glob("SecureBoot-*"))
    except OSError:
        candidates = []
    for candidate in candidates[:4]:
        try:
            raw = candidate.read_bytes()
        except OSError:
            continue
        # EFI variable attributes occupy the first four bytes; SecureBoot is the next byte.
        if len(raw) < 5 or raw[4] not in (0, 1):
            continue
        enabled = raw[4] == 1
        return {
            "enabled": enabled, "status": "ENABLED" if enabled else "DISABLED",
            "source": candidate.name, "detail": "Read from the EFI SecureBoot variable.",
        }
    return {
        "enabled": None, "status": "UNKNOWN", "source": None,
        "detail": "The SecureBoot EFI variable was not found or could not be parsed.",
    }


def _lockdown(sysfs_root: Path) -> dict[str, Any]:
    path = sysfs_root / "kernel/security/lockdown"
    raw = _read_text(path)
    if raw is None:
        return {"mode": None, "status": "UNKNOWN", "raw": None}
    tokens = raw.split()
    active = [token[1:-1] for token in tokens if token.startswith("[") and token.endswith("]")]
    mode = active[0] if active else None
    if mode not in {"none", "integrity", "confidentiality"}:
        return {"mode": None, "status": "UNKNOWN", "raw": raw}
    status = "DISABLED" if mode == "none" else "ENABLED"
    return {"mode": mode, "status": status, "raw": raw}


def _decode_taint(proc_root: Path) -> dict[str, Any]:
    raw = _read_text(proc_root / "sys/kernel/tainted")
    if raw is None:
        return {"value": None, "tainted": None, "flags": [], "unknown_bits": None, "status": "UNKNOWN"}
    try:
        value = int(raw, 10)
    except ValueError:
        return {"value": None, "tainted": None, "flags": [], "unknown_bits": None, "status": "UNKNOWN", "raw": raw}
    if value < 0:
        return {"value": None, "tainted": None, "flags": [], "unknown_bits": None, "status": "UNKNOWN", "raw": raw}
    flags = []
    known_mask = 0
    for bit, letter, name, description, severity in TAINT_FLAGS:
        mask = 1 << bit
        known_mask |= mask
        if value & mask:
            flags.append({"bit": bit, "letter": letter, "name": name, "description": description, "severity": severity})
    unknown_bits = value & ~known_mask
    return {
        "value": value, "tainted": value != 0, "flags": flags,
        "unknown_bits": unknown_bits, "status": "TAINTED" if value else "CLEAN",
    }


def audit_kernel_security(proc_root: Path = Path("/proc"), sysfs_root: Path = Path("/sys")) -> dict[str, Any]:
    """Inspect kernel taint, Secure Boot, lockdown and module loading policy."""
    secure_boot = _secure_boot(sysfs_root)
    lockdown = _lockdown(sysfs_root)
    signature_enforcement = _read_boolean_sysctl(proc_root / "sys/kernel/module_sig_enforce")
    modules_disabled = _read_boolean_sysctl(proc_root / "sys/kernel/modules_disabled")
    taint = _decode_taint(proc_root)

    recommendations: list[str] = []
    info_count = 0
    warning_count = 0
    for flag in taint["flags"]:
        if flag["severity"] == "WARN":
            warning_count += 1
            recommendations.append(flag["description"] + " Review kernel logs and module provenance.")
        else:
            info_count += 1
    if taint["unknown_bits"]:
        info_count += 1
        recommendations.append("Unknown kernel taint bits are set; preserve the raw value and check documentation for this kernel build.")
    if secure_boot["status"] == "DISABLED":
        info_count += 1
        recommendations.append("Secure Boot is disabled. This can be intentional, especially with custom kernels or dual-boot setups.")
    elif secure_boot["status"] in {"UNKNOWN", "NOT_APPLICABLE"}:
        info_count += 1
        recommendations.append("SecureBoot EFI variable state is unknown or not applicable; the variable is not exposed or could not be read. Do not interpret missing data as disabled.")
    if lockdown["status"] == "DISABLED":
        info_count += 1
        recommendations.append("Kernel lockdown is not active. This is not automatically a misconfiguration; assess it against your threat model.")
    elif lockdown["status"] == "UNKNOWN":
        info_count += 1
        recommendations.append("Kernel lockdown state is unavailable; securityfs may not be mounted or readable.")
    if signature_enforcement["status"] == "DISABLED":
        info_count += 1
        recommendations.append("Kernel module signature enforcement is disabled or not requested by this kernel configuration.")
    elif signature_enforcement["status"] == "UNKNOWN":
        info_count += 1
        recommendations.append("Kernel module signature-enforcement policy could not be read.")
    if modules_disabled["status"] == "ENABLED":
        info_count += 1
        recommendations.append("Kernel module loading is disabled for the remainder of this boot. This may be an intentional hardening measure.")
    elif modules_disabled["status"] == "UNKNOWN":
        info_count += 1
        recommendations.append("The kernel module-loading policy could not be read.")
    if taint["status"] == "UNKNOWN":
        info_count += 1
        recommendations.append("Kernel taint state could not be read from /proc/sys/kernel/tainted.")

    if not recommendations:
        recommendations.append("No notable kernel taint or exposed policy gap was detected in the inspected interfaces. This is not a complete security certification.")

    status = "WARN" if warning_count else ("INFO" if info_count else "OK")
    return {
        "mode": "kernel-security-posture",
        "status": status,
        "secure_boot": secure_boot,
        "lockdown": lockdown,
        "module_signature_enforcement": signature_enforcement,
        "module_loading_disabled": modules_disabled,
        "kernel_taint": taint,
        "summary": {
            "tainted": taint.get("tainted"),
            "taint_flag_count": len(taint.get("flags", [])),
            "warning_taint_flags": warning_count,
            "informational_findings": info_count,
            "secure_boot": secure_boot["status"],
            "lockdown": lockdown["status"],
            "module_signature_enforcement": signature_enforcement["status"],
            "module_loading_disabled": modules_disabled["status"],
        },
        "recommendations": recommendations,
        "limitations": [
            "A disabled Secure Boot or lockdown setting is not automatically a vulnerability; boot design and threat model matter.",
            "Secure Boot is read from the EFI SecureBoot variable when efivarfs is exposed and readable. Missing EFI data is unknown, not disabled.",
            "Kernel taint is a diagnostic signal and may persist after the original cause is removed.",
            "This audit does not verify firmware trust databases, boot-chain measurements, module certificate chains, or kernel configuration completeness.",
            "All checks are read-only; DriverLens does not change sysctls, EFI variables, lockdown, or module policy.",
        ],
    }
