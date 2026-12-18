# Changelog

## 0.2.0 — Device Detail & HTML Reports

- Expanded PCI inventory with subsystem IDs, revision, bound driver and driver module metadata.
- Added USB device and interface details while keeping parent devices and interfaces separate.
- Added optional deep modalias resolution with `modprobe --resolve-alias`; this is read-only and never loads a module.
- Added kernel module tree availability check for the running kernel.
- Added self-contained HTML reports with escaped content and owner-only file permissions.
- Improved verbose output with PCI/USB details and candidate module hints.
- Updated report schema to version 2.
- Expanded documentation, install instructions and release notes.
- Preserved the read-only, standard-library-only design.
