"""Read-only audit of currently loaded Linux kernel modules."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any


SAFE_MODULE_NAME = re.compile(r"[A-Za-z0-9_+-]{1,128}\Z")
MAX_MODULES = 512

# These per-module taint markers are useful in driver triage.
# The raw marker string is retained so unrecognized flags are not lost.
TAINT_MARKERS = {
    "P": "PROPRIETARY_LICENSE",
    "F": "FORCE_LOADED",
    "C": "STAGING_DRIVER",
    "O": "OUT_OF_TREE",
    "E": "UNSIGNED",
}


def _read(path: Path, default: str = "") -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except (OSError, UnicodeError):
        return default


def _safe_holders(raw: str) -> list[str]:
    if not raw or raw == "-":
        return []
    return sorted({name for name in raw.split(",") if SAFE_MODULE_NAME.fullmatch(name)})


def audit_loaded_modules(proc_root: Path = Path("/proc"), sysfs_root: Path = Path("/sys")) -> dict[str, Any]:
    """Inspect /proc/modules and matching /sys/module metadata without mutation."""
    modules_file = proc_root / "modules"
    try:
        raw_lines = modules_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        raw_lines = []
        proc_available = False
    else:
        proc_available = True

    parsed: list[tuple[str, int, int, list[str], str]] = []
    for line in raw_lines:
        fields = line.split()
        if len(fields) < 5:
            continue
        name = fields[0]
        if not SAFE_MODULE_NAME.fullmatch(name):
            continue
        try:
            size_bytes = int(fields[1], 10)
            refcount = int(fields[2], 10)
        except ValueError:
            continue
        if size_bytes < 0 or refcount < 0:
            continue
        parsed.append((name, size_bytes, refcount, _safe_holders(fields[3]), fields[4][:32]))

    truncated = len(parsed) > MAX_MODULES
    rows: list[dict[str, Any]] = []
    out_of_tree = 0
    unsigned = 0
    with_metadata = 0
    taint_metadata_available = 0
    force_loaded = 0
    proprietary = 0
    staging = 0
    sysfs_module_root = sysfs_root / "module"

    for name, size_bytes, refcount, proc_holders, state in parsed[:MAX_MODULES]:
        module_path = sysfs_module_root / name
        sysfs_present = module_path.is_dir()
        version = _read(module_path / "version") if sysfs_present else ""
        srcversion = _read(module_path / "srcversion") if sysfs_present else ""
        taint_path = module_path / "taint"
        try:
            raw_taint = taint_path.read_text(encoding="utf-8", errors="replace").strip() if sysfs_present else ""
            taint_available = sysfs_present and taint_path.is_file()
        except OSError:
            raw_taint = ""
            taint_available = False
        taint = raw_taint if taint_available else None
        if taint_available:
            taint_metadata_available += 1
        markers = [label for marker, label in TAINT_MARKERS.items() if marker in raw_taint]
        if "OUT_OF_TREE" in markers:
            out_of_tree += 1
        if "UNSIGNED" in markers:
            unsigned += 1
        if "FORCE_LOADED" in markers:
            force_loaded += 1
        if "PROPRIETARY_LICENSE" in markers:
            proprietary += 1
        if "STAGING_DRIVER" in markers:
            staging += 1

        holders_dir = module_path / "holders"
        try:
            holders = sorted(
                item.name for item in holders_dir.iterdir()
                if SAFE_MODULE_NAME.fullmatch(item.name)
            )
        except OSError:
            holders = proc_holders

        if version or srcversion or taint is not None or holders:
            with_metadata += 1

        rows.append({
            "name": name,
            "size_bytes": size_bytes,
            "refcount": refcount,
            "holders": holders,
            "state": state,
            "sysfs_available": sysfs_present,
            "version": version or None,
            "srcversion": srcversion or None,
            "taint_flags": taint,
            "taint_metadata_available": taint_available,
            "taint_markers": markers,
        })

    if not proc_available:
        status = "INFO"
        recommendations = ["The loaded-module list could not be read from /proc/modules. Check procfs visibility; no module state was changed."]
    elif not rows:
        status = "INFO"
        recommendations = ["No loadable modules were listed in /proc/modules. Built-in kernel drivers are not listed here, and minimal containers may expose an empty module list."]
    else:
        recommendations = []
        if unsigned:
            recommendations.append(
                "One or more loaded modules carry the kernel's unsigned-module taint marker. Verify their origin and signature policy; this is a warning to investigate, not proof of malicious code."
            )
        if force_loaded:
            recommendations.append(
                "One or more modules carry the force-loaded taint marker. Investigate why normal module compatibility checks were bypassed."
            )
        if out_of_tree:
            recommendations.append(
                "Out-of-tree modules are loaded. This is common for vendor drivers; verify that they are maintained and rebuilt for each kernel update."
            )
        if truncated:
            recommendations.append(f"Only the first {MAX_MODULES} loaded modules are shown; the module list was truncated for report size.")
        missing_taint = len(rows) - taint_metadata_available
        if missing_taint:
            recommendations.append(
                f"Per-module taint metadata is unavailable for {missing_taint} module(s); unsigned and out-of-tree markers could not be ruled out for those entries."
            )
        if not recommendations:
            recommendations.append("No out-of-tree, unsigned or force-loaded markers were exposed for the inspected loaded modules. This does not certify module safety or hardware functionality.")
        status = "WARN" if unsigned or force_loaded else ("INFO" if out_of_tree or proprietary or staging or missing_taint or with_metadata < len(rows) or truncated else "OK")

    return {
        "mode": "loaded-modules",
        "status": status,
        "summary": {
            "total": len(parsed),
            "inspected": len(rows),
            "out_of_tree": out_of_tree,
            "unsigned": unsigned,
            "force_loaded": force_loaded,
            "proprietary_license": proprietary,
            "staging_driver": staging,
            "taint_metadata_available": taint_metadata_available,
            "taint_metadata_missing": len(rows) - taint_metadata_available,
            "with_sysfs_metadata": with_metadata,
            "sysfs_unavailable": sum(1 for item in rows if not item["sysfs_available"]),
        },
        "modules": rows,
        "truncated": truncated,
        "recommendations": recommendations,
        "limitations": [
            "Only currently loadable modules listed in /proc/modules are inspected; built-in kernel drivers are not listed there.",
            "Out-of-tree status is not inherently unsafe; many legitimate vendor drivers are out-of-tree.",
            "Per-module taint markers are read from /sys/module/<name>/taint when the kernel exposes them. Missing metadata is unknown, not a clean bill of health.",
            "A force-loaded marker indicates a module was loaded while bypassing normal compatibility checks; investigate the reason before relying on it.",
            "Module metadata and taint markers do not prove that a driver is safe, vulnerable, or functionally correct.",
            "DriverLens does not load, unload, install, remove, bind, unbind, or blacklist modules.",
        ],
    }
