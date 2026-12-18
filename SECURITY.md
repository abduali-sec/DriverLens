# Security Policy

## Scope

DriverLens is a local, read-only diagnostic tool. It reads Linux sysfs and, when available, queries the current boot's kernel journal through `journalctl`.

## Reporting a problem

Please report suspected vulnerabilities privately through GitHub's security advisory feature if it is enabled for this repository. Otherwise, open a minimal issue that does not include private logs, serial numbers, MAC addresses, or other identifying data.

## Data handling

- No telemetry or network upload is implemented.
- JSON reports may include PCI/USB hardware IDs and driver names.
- Saved reports use mode `0600` on supported POSIX filesystems.
- Review reports before sharing them.

## Safe operation

Do not run as root for normal scans. DriverLens does not load, unload, bind, or blacklist drivers and does not modify the operating system.

## Deep mode

The optional `--deep` flag invokes `modprobe --resolve-alias` with modalias strings read from sysfs. It only asks the module utility to resolve aliases; it does not load, unload, install, remove, blacklist, or bind a module. If `modprobe` is unavailable or times out, candidate-module data is reported as unavailable.

## HTML reports

HTML reports are generated locally, escape hardware-provided labels before embedding them, and are written with owner-only permissions (`0600`). Reports may still contain hardware IDs, product labels and driver names. Review them before sharing.
