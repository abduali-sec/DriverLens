# DriverLens 0.2.0 — Device Detail Update

DriverLens 0.2.0 improves hardware inventory, driver visibility and shareable local reports while keeping scans read-only.

## What's new

- Detailed PCI inventory: subsystem IDs, revision, bound driver and driver-module information.
- Detailed USB inventory: vendor/product IDs, product labels and per-interface driver binding.
- Optional deep mode resolves PCI/USB modaliases to candidate kernel modules using `modprobe --resolve-alias`.
- Kernel module directory check for the running kernel.
- Self-contained HTML report export.
- Improved verbose device view and expanded JSON schema.

## Quick start

```bash
chmod +x install.sh
./install.sh
driverlens
```

## Useful commands

```bash
driverlens --verbose
driverlens --deep
driverlens --json
driverlens --save-report driver-report.json
driverlens --html-report driver-report.html
```

## Safety

DriverLens remains read-only. Deep mode only asks `modprobe` to resolve aliases; it does not load or unload modules. Reports may include hardware identifiers and product labels; review them before sharing.
