# Changelog

## 0.4.0 — Loaded Kernel Module Audit

- Added opt-in `--module-audit` for read-only inspection of currently loaded modules.
- Reads `/proc/modules` and `/sys/module` for state, size, reference count, holders, version and source-version metadata.
- Preserves per-module taint flags and labels `P` (proprietary), `F` (force-loaded), `C` (staging), `O` (out-of-tree) and `E` (unsigned) markers when exposed by sysfs.
- Treats out-of-tree modules as informational; unsigned and force-loaded markers are warnings for investigation, not proof of maliciousness.
- Reports missing per-module taint metadata as unknown instead of implying that no warning markers exist.
- Added module-audit detail to terminal, JSON and self-contained HTML reports.
- Upgraded the JSON report schema to version 4 and refreshed installation and usage documentation.
- Preserved the read-only design; no module is loaded, unloaded, installed, removed, bound or blacklisted.
- Added synthetic sysfs/procfs tests for metadata parsing, taint classification, malformed inputs, CLI behavior and HTML escaping.


## 0.3.0 — Driver Compatibility Analyzer

- Added a conservative compatibility analysis for unbound PCI devices and USB interfaces.
- Added optional `--compatibility` scan using `modprobe --resolve-alias` and `modinfo -F vermagic`.
- Compares candidate module vermagic with the currently running kernel release.
- Reports `DRIVER_BOUND`, `CANDIDATE_MATCH`, `KERNEL_MISMATCH`, `NO_ALIAS_MATCH`, `ALIAS_UNAVAILABLE`, `NO_SEPARATE_DRIVER_EXPECTED`, `CANDIDATE_UNVERIFIED`, `NOT_ASSESSED` and `NO_MODALIAS` states.
- Added actionable, non-destructive recommendations and explicit limits to text, JSON and HTML reports.
- Added compatibility summary counters and upgraded the JSON report schema to version 3.
- Kept all scans read-only; no module is loaded, unloaded, installed, bound or blacklisted.
- Expanded tests and refreshed installation, usage and troubleshooting documentation.

## 0.2.0 — Device Detail & HTML Reports

- Expanded PCI inventory with subsystem IDs, revision, bound driver and driver-module metadata.
- Added USB device and interface details while keeping parent devices and interfaces separate.
- Added optional deep modalias resolution with `modprobe --resolve-alias`; this is read-only and never loads a module.
- Added kernel module tree availability check for the running kernel.
- Added self-contained HTML reports with escaped content and owner-only file permissions.
- Improved verbose output with PCI/USB details and candidate module hints.
- Updated report schema to version 2.
- Preserved the read-only, standard-library-only design.
