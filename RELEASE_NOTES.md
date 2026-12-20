# DriverLens 0.7.0 — Hardware Telemetry Snapshot

DriverLens 0.7.0 adds an opt-in, one-shot hardware telemetry snapshot while preserving the project's read-only, standard-library-only design.

## What's new

- `driverlens --telemetry` and alias `driverlens --performance-snapshot` take a point-in-time local snapshot.
- hwmon temperatures, fan RPM and power sensor values are collected when the kernel exposes them.
- DRM GPU information includes PCI vendor/device IDs, bound driver, GPU busy percentage and VRAM totals/usage when available.
- Network telemetry includes non-loopback interface operational state, carrier, speed and duplex.
- IP addresses, MAC addresses, SSIDs, packet contents and credentials are not collected.
- Text, JSON and self-contained HTML reports include the snapshot.
- Missing sensor data is reported as unavailable/INFO, not as a fault. Telemetry does not change the overall system health status.
- JSON report schema is version 6.

## Quick start

```bash
chmod +x install.sh
./install.sh
driverlens --telemetry
driverlens --telemetry --save-report telemetry.json --html-report telemetry.html
```

## Validation and limitations

Telemetry is a one-time reading, not continuous monitoring, a performance benchmark or a fan-control feature. Sensor support varies by device, driver and kernel. No universal temperature safety threshold is assumed. Values are bounded and validated before inclusion; malformed or out-of-range readings are omitted.

## Safety

DriverLens remains read-only. It does not load/unload modules, write sysfs, change fan speeds, alter network settings, run background services or upload reports.
