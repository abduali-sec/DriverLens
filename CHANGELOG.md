# Changelog

## 0.8.0 — Hardware Baseline & Change Comparison

- Added `--compare-report` to compare the current hardware/driver inventory with a previously saved DriverLens JSON report.
- Detects PCI/USB device additions and removals, hardware identity changes, PCI driver and USB interface binding changes, and kernel-release changes.
- Compares loaded-module additions/removals when both baseline and current reports include `--module-audit`.
- Added `--fail-on-change` for scripts and automation; returns exit code 1 only when the comparison finds changes.
- Adds comparison results to terminal, JSON and offline HTML reports; current reports can be saved and reused as future baselines.
- Validates baseline report structure, accepts older DriverLens report schemas, caps baseline input at 5 MiB and bounds reported change details.
- Escapes untrusted comparison values in HTML and removes terminal control characters from comparison identifiers/labels.
- Sensor readings and transient kernel warnings are intentionally excluded from change comparison.
- Bumps the JSON report schema to version 7.
- Preserves local, read-only operation. No background watcher, network upload or device mutation is added.

## 0.7.0 — Hardware Telemetry Snapshot

- Added the MIT License in the repository root and linked it from the README.

- Added opt-in `--telemetry` / `--performance-snapshot` for a one-time local hardware telemetry snapshot.
- Reads hwmon temperature, fan RPM and power values when exported by the kernel and device driver.
- Reads DRM GPU PCI IDs, driver binding, GPU busy percentage and VRAM totals/usage when available.
- Reads non-loopback network interface state, carrier, speed and duplex without reading IP or MAC addresses.
- Adds telemetry summaries to terminal, JSON and self-contained HTML reports; missing values remain informational and do not affect the overall health status.
- Applies bounds and format checks to sysfs numeric values and limits the number of reported devices/sensors.
- Bumps the JSON report schema to version 6.
- Keeps collection opt-in, one-shot and read-only; no background service, network upload, benchmark or fan control is added.

## 0.5.0 — Kernel Security Posture Audit

- Added `driverlens --kernel-security` to inspect kernel taint, EFI Secure Boot state, lockdown mode, module signature enforcement and module-loading policy.
- Added `driverlens --security-audit` to run the loaded-module and kernel-security audits together.
- Added structured JSON and offline HTML output for security posture findings.
- Unknown and inaccessible kernel interfaces remain explicitly unknown; missing EFI data is never interpreted as Secure Boot being disabled.
- Decodes documented kernel taint bits and preserves unknown future/vendor bits.
- Added synthetic fixture tests for UEFI, legacy boot, policy availability, taint decoding, CLI exit behavior and HTML escaping.
- Bumped the JSON report schema to version 5.
- All checks remain read-only.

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
