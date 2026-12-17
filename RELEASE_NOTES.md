# DriverLens 0.1.0 — Initial Release

DriverLens is a lightweight, read-only Linux driver health checker.

## Features
- Inspect PCI driver binding and hardware IDs.
- Count USB devices and interface-level driver bindings.
- Report loaded kernel module count.
- Detect common firmware-load and driver-probe warnings in the current boot journal.
- Summarize results as OK, INFO, WARN, or FAIL.
- Print human-readable output or JSON.
- Save a local JSON report with owner-only file permissions.
- Install for the current user without sudo or pip dependencies.

## Install
Extract the archive and run:

```bash
chmod +x install.sh
./install.sh
driverlens
```

## Safety
DriverLens does not modify drivers, kernel settings, firmware, boot configuration, or package state. Scan data is not uploaded.

## Tests
Run the included suite with:

```bash
python3 -m unittest discover -s tests -v
```
