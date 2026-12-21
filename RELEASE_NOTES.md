# DriverLens 0.8.0 — Hardware Baseline & Change Comparison

DriverLens 0.8.0 adds a local baseline comparison workflow. Save a known-good JSON report, then compare a later scan to identify hardware and driver-configuration changes.

## What is new

- `driverlens --compare-report baseline.json` compares current and saved reports.
- Detects PCI and USB device additions/removals and hardware identity changes.
- Detects PCI driver changes and USB-interface driver binding changes.
- Detects running kernel-release changes.
- Compares loaded module additions/removals when both reports include `--module-audit`.
- `--fail-on-change` returns exit code 1 when comparison detects differences, useful in scripts.
- Comparison appears in terminal, JSON and standalone HTML reports.
- New reports can be saved with `--save-report` and used as the next baseline.
- Baseline parsing is local, read-only, capped at 5 MiB and validates the DriverLens report structure.
- Comparison excludes temperature, fan, GPU-load, VRAM and network-link readings because they are expected to fluctuate.
- JSON report schema is version 7.

## Quick start

Save a baseline:

```bash
driverlens --save-report ~/driverlens-baseline.json
```

Compare later:

```bash
driverlens --compare-report ~/driverlens-baseline.json --verbose
```

Save the comparison as HTML:

```bash
driverlens --compare-report ~/driverlens-baseline.json \
  --save-report ~/driverlens-current.json \
  --html-report ~/driverlens-drift.html
```

For automation:

```bash
driverlens --compare-report ~/driverlens-baseline.json --fail-on-change
```

## Interpretation and limitations

A detected change is a diagnostic finding, not proof of a fault, compromise or attack. PCI addresses and USB bus paths may change after reboot or reconnection. Loaded modules are compared only if both reports contain the optional module audit. Sensor readings and transient kernel journal warnings are not compared.

Baseline reports may contain hardware IDs, product labels and driver names. Keep them private and review them before sharing. The baseline is parsed as data and never executed.

## Safety

DriverLens remains read-only. The comparison reads a local report and the current sysfs/procfs state. It does not load/unload modules, install/remove drivers, modify device state, start a background service or upload reports.

## License

DriverLens is distributed under the MIT License. See the `LICENSE` file included in this archive.
