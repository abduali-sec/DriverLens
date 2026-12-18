# Changelog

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
