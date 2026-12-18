# DriverLens 0.3.0 — Driver Compatibility Analyzer

DriverLens 0.3.0 adds a conservative compatibility analysis layer on top of the PCI/USB inventory introduced in 0.2.0.

## What's new

- `driverlens --compatibility` resolves device modaliases with `modprobe --resolve-alias`.
- Candidate module metadata is inspected with `modinfo -F vermagic` when available.
- Candidate vermagic is compared with the running kernel release.
- Reports distinguish bound drivers, matching candidates, kernel mismatches, no alias match, unavailable alias resolution, bridge/core-managed devices, unavailable metadata and devices that cannot be assessed.
- Text, JSON and offline HTML reports include compatibility details and actionable recommendations.
- JSON report schema is now version 3.

## Quick start

```bash
chmod +x install.sh
./install.sh
driverlens
```

## Compatibility analysis

```bash
driverlens --compatibility
driverlens --compatibility --json
driverlens --compatibility --html-report driverlens-compatibility.html
```

## Safety

DriverLens remains read-only. `modprobe --resolve-alias` and `modinfo` inspect metadata only. The application never loads, unloads, installs, removes, binds, or blacklists a driver. A matching module alias/vermagic is evidence, not proof that a device will function correctly.

## Testing

The release test suite covers synthetic sysfs fixtures, module metadata outcomes, missing optional tools, timeout handling, report escaping, private report permissions and CLI behavior.
