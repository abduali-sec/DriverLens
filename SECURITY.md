# Security Policy

## Scope

DriverLens is a local, read-only Linux hardware and driver diagnostic tool. It reads sysfs and may inspect current-boot kernel journal messages. Optional compatibility mode invokes `modprobe --resolve-alias` and `modinfo -F vermagic` to inspect metadata. Optional module-audit mode reads `/proc/modules` and `/sys/module` only.

## Reporting a problem

Please report suspected vulnerabilities privately through GitHub's security advisory feature if it is enabled for this repository. Otherwise, open a minimal issue that does not include serial numbers, MAC addresses, private logs or other identifying information.

## Data handling

- No background telemetry service, daemon or network upload is implemented. Optional `--telemetry` performs a one-time local sysfs snapshot only.
- Reports may include hardware IDs, product labels, driver names, kernel release, loaded module names/versions/taint markers and matched kernel log lines.
- Saved reports use owner-only file permissions (`0600`) on supported POSIX filesystems.
- Review reports before sharing them.

## Safe operation

Do not run as root for normal scans. DriverLens does not install, remove, reload, bind, unbind or blacklist drivers. It does not modify kernel parameters, firmware, bootloader settings or package state. Module audit does not load or unload modules.

## Compatibility mode

`--compatibility` resolves modaliases and reads candidate module vermagic only. It does not load or execute candidate modules. Missing `modprobe`, `modinfo` or metadata is reported as unverified, not as proof that a device is unsupported.

## Interpretation limits

A driver binding or module metadata match does not certify hardware functionality. An unbound device or missing alias is not automatically defective; built-in drivers, special devices, containers and vendor-specific configurations can affect the result.

## Loaded module audit

`--module-audit` reads the module list and sysfs metadata only. The `O` out-of-tree marker is not automatically unsafe; vendor drivers commonly use it. The `E` unsigned and `F` force-loaded markers are reported as points to investigate, not proof of maliciousness. Missing taint metadata is reported as unknown.

## Read-only kernel posture checks

The `--kernel-security` and `--security-audit` modes read selected `/proc` and `/sys` interfaces, including the kernel taint value, Secure Boot EFI variable (when exposed), lockdown mode, module signature enforcement and module-loading policy. They do not write to these interfaces. Missing or inaccessible values are reported as unknown/not applicable rather than inferred. Findings are diagnostic signals, not a complete boot-chain or platform-security certification.


## Hardware telemetry snapshot

The opt-in `--telemetry` mode reads selected hwmon, DRM and network-interface sysfs attributes. It does not read IP/MAC addresses, SSIDs, packet contents or credentials. It does not write sysfs, change fan speeds, reconfigure networking or run continuously. Sensor labels and readings may identify hardware models or operating conditions; review saved reports before sharing.


## Baseline comparison

The `--compare-report` option reads a user-selected DriverLens JSON report as a baseline. Input is limited to 5 MiB and validated before comparison; the file is parsed as data and is never executed. Comparison is local and does not upload either report. Baselines may contain PCI/USB hardware identifiers, device labels, driver names and kernel versions. Keep them private and review them before sharing. Differences are diagnostic indicators, not proof of compromise or a hardware fault.
