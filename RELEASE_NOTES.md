# DriverLens 0.4.0 — Loaded Kernel Module Audit

DriverLens 0.4.0 adds an opt-in audit of currently loaded Linux kernel modules while preserving the existing PCI/USB inventory, firmware diagnostics and compatibility analyzer.

## What's new

- `driverlens --module-audit` inspects modules listed in `/proc/modules`.
- Reads `/sys/module` metadata when available: module state, version, source version, holders, reference count and size.
- Preserves raw per-module taint flags and highlights `O` (out-of-tree), `E` (unsigned), and `F` (force-loaded) markers; `P` (proprietary-license) and `C` (staging-driver) markers are labelled too.
- Out-of-tree markers remain informational; unsigned and force-loaded markers produce warnings to investigate. None of these markers alone proves that a module is malicious or defective. Missing taint metadata is explicitly reported as unknown.
- Terminal, JSON and offline HTML reports now include module-audit summaries and details.
- JSON report schema is version 4.

## Quick start

```bash
chmod +x install.sh
./install.sh
driverlens

driverlens --module-audit
driverlens --module-audit --verbose
driverlens --module-audit --save-report modules.json --html-report modules.html
```

## Safety and limitations

The audit only reads `/proc/modules` and `/sys/module`. It does not call `modprobe`, `insmod`, `rmmod`, or package managers and never changes loaded-module state. Built-in kernel drivers are not listed in `/proc/modules`. Missing sysfs metadata is unknown, not a clean bill of health.

## Testing

The release test suite completed successfully: **63 tests passed** in the build environment.


```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile driverlens.py driverlens/*.py
bash -n install.sh uninstall.sh
```
