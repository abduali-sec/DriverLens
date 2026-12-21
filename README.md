<div align="center">

# DriverLens

### Linux Driver Health, Compatibility, Security & Telemetry Auditor

**Inspect hardware bindings, kernel-module compatibility, security posture and a one-shot hardware telemetry snapshot.**

![Linux](https://img.shields.io/badge/platform-Linux-222222?logo=linux&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-success)
![Mode](https://img.shields.io/badge/mode-read--only-blue)
![Version](https://img.shields.io/badge/version-0.8.0-informational)

[**Download latest release**](https://github.com/abduali-sec/DriverLens/releases/latest) · [Quick install](#quick-install) · [Compatibility analysis](#driver-compatibility-analysis) · [Report a problem](https://github.com/abduali-sec/DriverLens/issues)

</div>

---

DriverLens is a lightweight Linux utility for hardware inventory, driver diagnostics, kernel-module compatibility triage and read-only kernel security posture checks. It helps answer practical questions:

1. **What PCI and USB hardware did Linux detect?**
2. **Which driver is currently attached to each device or USB interface?**
3. **Did the current boot log report firmware or driver-probe problems?**
4. **For an unbound device, does the current kernel's module alias database contain a candidate whose `vermagic` matches the running kernel?**
5. **Which loadable kernel modules are active, and does sysfs expose out-of-tree or unsigned taint markers?**
6. **What temperatures, fan speeds, GPU load/VRAM and network-link state does sysfs expose right now?**
7. **Did the PCI/USB inventory, driver bindings, kernel release or loaded-module set change since a saved baseline?**

DriverLens uses Python's standard library and Linux sysfs. No `pip`, database, daemon, telemetry upload or heavyweight GUI is required. Optional hardware telemetry is a one-time local snapshot, not a background monitor. Normal scans are read-only and do not require root.

## Quick install

### Arch Linux / CachyOS

```bash
sudo pacman -S --needed unzip python
```

### Debian / Ubuntu / Linux Mint

```bash
sudo apt install unzip python3
```

### Fedora

```bash
sudo dnf install unzip python3
```

Then on any supported distribution:

1. Download **`DriverLens-0.8.0.zip`** from the [latest GitHub Release](https://github.com/abduali-sec/DriverLens/releases/latest).
2. Extract it and open a terminal in the extracted `DriverLens-0.8.0` directory.
3. Install for your current user and launch:

```bash
chmod +x install.sh
./install.sh
driverlens
```

The installer does **not** use `sudo` and does not install Python packages. It places the application in `~/.local/share/driverlens/app` and the command in `~/.local/bin/driverlens`. Add `~/.local/bin` to your shell `PATH` if needed:

```bash
# Bash
export PATH="$HOME/.local/bin:$PATH"

# Fish
fish_add_path ~/.local/bin
```

## Run without installing

From the extracted project directory:

```bash
python3 driverlens.py
# or
python3 -m driverlens
```

## Driver compatibility analysis

Run the compatibility analyzer when you want more than a basic hardware inventory:

```bash
driverlens --compatibility
```

For each unbound PCI device and USB interface, DriverLens:

1. Reads the device modalias from sysfs.
2. Asks `modprobe --resolve-alias` for matching module names.
3. When `modinfo` is available, reads each candidate's `vermagic`.
4. Compares the candidate's kernel release token with the currently running kernel.
5. Reports a conservative result and a non-destructive next-step recommendation.

Example outcomes:

| Result | Meaning |
|---|---|
| `DRIVER_BOUND` | A driver is attached. This does not prove every device feature works. |
| `CANDIDATE_MATCH` | An alias candidate exists and its `vermagic` matches the running kernel. It is not currently bound. |
| `KERNEL_MISMATCH` | A candidate's `vermagic` differs from the running kernel. |
| `NO_ALIAS_MATCH` | No candidate was returned by the current module alias database. This is a warning to investigate, not proof of a broken device. |
| `CANDIDATE_UNVERIFIED` | A candidate exists, but its module metadata could not be checked. |
| `NOT_ASSESSED` | Deep compatibility analysis was not requested. |
| `ALIAS_UNAVAILABLE` | Deep mode ran, but `modprobe` or the running kernel module index was unavailable. |
| `NO_MODALIAS` | The device does not expose a modalias for this check. |
| `NO_SEPARATE_DRIVER_EXPECTED` | A PCI bridge-class device is commonly managed by kernel core code and may not need a separate module. |

### Important limitations

A matching modalias and `vermagic` are useful evidence, **not a certification of compatibility or functionality**. PCI bridge-class devices are treated conservatively because many are handled by kernel PCI core code without a separate loadable module. A module may still need firmware, kernel configuration options, device-specific setup or additional dependencies. Built-in drivers may not have a loadable module file. Some devices need no separate driver. An unbound device is not automatically defective.

Compatibility mode is read-only. It runs `modprobe --resolve-alias` and `modinfo -F vermagic` only. It never loads, unloads, installs, removes, binds, unbinds or blacklists a module. Missing optional tools are reported as unverified or unavailable rather than as incompatibility.

## Loaded kernel module audit

Run a focused audit of modules currently listed in `/proc/modules`:

```bash
driverlens --module-audit

# Include each loaded module's state, version, taint markers and holders
driverlens --module-audit --verbose

# Save a private JSON and offline HTML report
driverlens --module-audit --save-report modules.json \
  --html-report modules.html
```

The audit reads `/proc/modules` and `/sys/module`. It reports module size, reference count, holders, version/source version when exposed, and the raw per-module taint string. It highlights the kernel's `O` (out-of-tree), `E` (unsigned), and `F` (force-loaded) markers; `P` (proprietary-license) and `C` (staging-driver) markers are also preserved and labelled. Out-of-tree modules are informational because legitimate vendor drivers commonly use them; unsigned or force-loaded markers return a warning for investigation, not a claim that a module is malicious. Missing taint metadata is reported as unknown, never as a clean result.

Only loadable modules visible in `/proc/modules` are listed; built-in kernel drivers are not. Missing sysfs metadata is shown as unknown, not as proof that modules are clean. The audit does not run `modprobe`, load/unload modules, or change system state.

## Kernel security posture audit

Run a read-only audit of selected kernel trust and policy signals:

```bash
driverlens --kernel-security

# Run both loaded-module and kernel-security audits together
driverlens --security-audit

# Save machine-readable and offline HTML reports
driverlens --security-audit --json --save-report security-audit.json \
  --html-report security-audit.html
```

The audit inspects:

- Kernel taint state from `/proc/sys/kernel/tainted`, decoding documented flags such as `F` (force-loaded), `W` (kernel warning), `O` (out-of-tree) and `E` (unsigned module). Unknown bits are retained.
- Secure Boot from the EFI `SecureBoot` variable when the EFI interface and efivarfs are available. Missing EFI data is reported as unknown or not applicable, never as disabled.
- Kernel lockdown mode from `/sys/kernel/security/lockdown` when securityfs exposes it.
- Module signature enforcement (`/proc/sys/kernel/module_sig_enforce`) and whether module loading has been disabled for the current boot.

A warning-level kernel taint (for example, unsigned/force-loaded modules, a kernel warning, or an Oops/BUG marker) returns exit code `1`. Disabled Secure Boot, inactive lockdown or unavailable interfaces are informational rather than automatic vulnerability findings; the correct settings depend on boot design and threat model. Kernel taint can persist after the original cause has been removed.

The audit does not verify the full boot chain, firmware trust databases, certificate chains or kernel configuration completeness. It never writes sysctls, EFI variables or lockdown controls and never changes module policy.

## Hardware telemetry snapshot

Collect a one-time snapshot of sensor and interface values exposed by the running kernel:

```bash
# Temperatures, fan RPM, power sensors, GPU load/VRAM and network link state
driverlens --telemetry

# JSON or a saved offline HTML report
driverlens --telemetry --json
driverlens --telemetry --save-report telemetry.json \
  --html-report telemetry.html
```

`--performance-snapshot` is an alias for `--telemetry`. The snapshot reads:

- hwmon temperature (`temp*_input`), fan (`fan*_input`) and power (`power*_input` / `power*_average`) sensors when exposed;
- DRM GPU PCI IDs, driver name, `gpu_busy_percent` and VRAM totals/usage when the driver exports those attributes;
- non-loopback network interface operational state, carrier, speed and duplex.

This is a point-in-time reading, not continuous sampling, a benchmark or a fan-control feature. Sensor support varies by hardware, driver and kernel. The tool does not assume a universal safe temperature threshold. It does not read IP addresses, MAC addresses, wireless SSIDs, traffic contents or network credentials. Missing metrics are reported as unavailable, not as a device fault.

## What it checks

| Area | What is inspected | How to interpret it |
|---|---|---|
| PCI hardware | Hardware IDs, class, revision, subsystem IDs, modalias and direct driver binding | A bound driver is useful evidence; an unbound device needs context |
| USB hardware | USB vendor/product IDs and interface-level driver bindings | USB drivers commonly bind to interfaces rather than parent devices |
| Driver metadata | Bound driver, associated module, module candidates and `vermagic` when available | Candidates are hints; a match does not guarantee hardware function |
| Kernel modules | Loaded module count, active module state/version, holders and sysfs taint markers in `--module-audit` mode | Missing metadata is unknown; out-of-tree is informational; unsigned markers need investigation |
| Kernel security | Kernel taint, Secure Boot, lockdown, signature enforcement and module-loading policy in `--kernel-security` mode | Missing interfaces are unknown; disabled policy is context-dependent |
| Hardware telemetry | One-time hwmon temperature/fan/power values, DRM GPU load/VRAM and network link state in `--telemetry` mode | Only values exposed by sysfs are shown; missing sensors are not failures |
| Firmware | Current-boot kernel journal messages matching common firmware-load failures | A warning needs context and may be transient |
| Driver probes | Common kernel messages about failed probes or USB enumeration | A warning may be transient or unrelated to a currently used device |

## Useful commands

| Command | Purpose |
|---|---|
| `driverlens` | Fast, concise health check |
| `driverlens --doctor` | Explicit concise diagnostic scan |
| `driverlens --verbose` | Show PCI/USB inventory and matched kernel events |
| `driverlens --deep` | Resolve PCI/USB modaliases to candidate modules |
| `driverlens --compatibility` | Resolve aliases and compare candidate `vermagic` with the running kernel |
| `driverlens --compatibility --json` | Print compatibility details as JSON |
| `driverlens --module-audit` | Inspect loaded modules and per-module taint metadata |
| `driverlens --module-audit --verbose` | List module versions, holders and taint markers |
| `driverlens --kernel-security` | Inspect Secure Boot, lockdown, signature enforcement and kernel taint |
| `driverlens --security-audit` | Run both module and kernel-security audits |
| `driverlens --telemetry` | Take a one-time temperature, fan, power, GPU and network snapshot |
| `driverlens --performance-snapshot` | Alias for `--telemetry` |
| `driverlens --telemetry --html-report telemetry.html` | Save the telemetry snapshot in offline HTML |
| `driverlens --compare-report baseline.json` | Compare current PCI/USB inventory and driver bindings with a saved report |
| `driverlens --compare-report baseline.json --verbose` | Show individual added, removed and changed devices/drivers |
| `driverlens --compare-report baseline.json --fail-on-change` | Return exit code 1 when inventory or driver changes are found |
| `driverlens --compare-report baseline.json --html-report drift.html` | Save the comparison as a self-contained HTML report |
| `driverlens --json` | Print the full basic report as JSON |
| `driverlens --save-report report.json` | Save a local JSON report with owner-only permissions |
| `driverlens --html-report report.html` | Save a self-contained HTML report with owner-only permissions |
| `driverlens --compatibility --html-report compatibility.html` | Save a compatibility report as HTML |
| `driverlens --module-audit --html-report modules.html` | Save a module-audit report as HTML |
| `driverlens --security-audit --html-report security.html` | Save both security audits as HTML |
| `driverlens --version` | Show the installed version |
| `driverlens --help` | Show all options |

### Example: inspect a report

```bash
driverlens --compatibility --verbose

driverlens --compatibility --save-report ~/driverlens-report.json \
  --html-report ~/driverlens-report.html
```

Open the HTML file in a browser. It is self-contained and works offline. Saved reports are created with owner-only file permissions (`0600`). Review hardware IDs and product labels before sharing a report.

## Hardware baseline and change comparison

Save a baseline report after a known-good setup:

```bash
driverlens --save-report ~/driverlens-baseline.json
```

To include loaded kernel modules in the comparison, enable the module audit for both the baseline and the later scan:

```bash
driverlens --module-audit --save-report ~/driverlens-baseline-with-modules.json
driverlens --module-audit --compare-report ~/driverlens-baseline-with-modules.json --verbose
```

After a kernel update, driver change or hardware reconnect, compare the current inventory with that baseline:

```bash
driverlens --compare-report ~/driverlens-baseline.json --verbose
```

To save the current report and an offline HTML comparison:

```bash
driverlens --compare-report ~/driverlens-baseline.json \
  --save-report ~/driverlens-current.json \
  --html-report ~/driverlens-drift.html
```

For scripts, `--fail-on-change` returns exit code `1` when differences are detected:

```bash
driverlens --compare-report ~/driverlens-baseline.json --fail-on-change
```

The comparison identifies PCI/USB devices added or removed, hardware identity changes, PCI and USB-interface driver-binding changes, kernel-release changes and loaded-module additions/removals when both reports include `--module-audit`. Baseline JSON is validated and limited to 5 MiB before parsing. Sensor readings and transient kernel warnings are deliberately excluded because they fluctuate. Device bus paths can change after reboot or reconnection, so review differences in context. A detected change is not proof of a fault or attack.

Saved reports can include hardware IDs, product labels and driver names. Keep baseline files private and review them before sharing.

## Status meanings

The main health summary uses:

- **OK** — no known warning pattern was found in the inspected sources.
- **INFO** — useful context, unavailable optional information, an unbound device or a module-tree note; this does not necessarily indicate a problem.
- **WARN** — possible firmware-load or driver-probe issue was found in the current boot journal.
- **FAIL** — required sysfs device information could not be inspected.

The separate compatibility, module-audit and kernel-security summaries use `OK`, `INFO` or `WARN`. Telemetry has its own `OK`/`INFO` status and does not change the overall health result. A candidate mismatch/no alias match, an unsigned-module marker, a force-loaded marker or warning-level kernel taint is a reason to investigate, not a definitive diagnosis. An out-of-tree module alone is informational. Exit code for `--compatibility`, `--module-audit`, `--kernel-security` or `--security-audit` is `1` when a requested section is `WARN`, `0` for `OK`/`INFO`, and `2` for a fatal CLI/report error.

These labels are triage hints, not a certified hardware health score. A clean result does not prove that every device works correctly or that every driver is optimal.

## Uninstall

From the extracted project directory:

```bash
./uninstall.sh
```

Uninstall removes the application and launcher. Reports saved at locations you selected are not deleted.

## Requirements

- Linux with `/sys` mounted (standard on normal Linux installations).
- Python 3.9 or newer.
- `journalctl` is optional. Without it, hardware inventory still works but current-boot journal checks are unavailable.
- `modprobe` is optional and used for read-only modalias resolution in `--deep` and `--compatibility`.
- `modinfo` is optional and used only to inspect candidate module `vermagic` in `--compatibility`.
- `--module-audit` uses `/proc/modules` and `/sys/module`; no extra executable is required.
- `--kernel-security` reads selected `/proc` and `/sys` interfaces; no extra executable is required.
- `--telemetry` reads hwmon, DRM and network sysfs attributes; no extra executable is required.
- `unzip` is required only to extract the ZIP release; `tar` can extract TAR.GZ.

No package-manager-specific dependencies are required. DriverLens is intended for Arch Linux, CachyOS, Gentoo, Debian, Ubuntu, Linux Mint, Fedora, openSUSE and other Linux distributions.

## Development and tests

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile driverlens.py driverlens/*.py
bash -n install.sh uninstall.sh
```

Tests use synthetic sysfs fixtures and mocked command responses. They do not modify real devices or load/unload modules.

## Safety and privacy

- DriverLens is strictly read-only.
- It does not install, remove, reload, blacklist, bind or unbind drivers.
- It does not modify kernel parameters, firmware, bootloader settings or package state.
- It does not upload scan data or run a background service.
- Normal hardware detection does not require root. Journal entries may be restricted by system log permissions.
- Reports may include PCI/USB hardware IDs, product labels, driver names, module versions, taint markers, sensor labels/readings, network interface names and matched kernel log lines. It does not include network addresses. Review them before sharing.

See [SECURITY.md](SECURITY.md) for the security policy.

## Project status

**0.8.0 — Hardware Baseline & Change Comparison.** DriverLens is an early diagnostic aid, not a replacement for distribution support tools, vendor diagnostics or hands-on troubleshooting.

## License

DriverLens is licensed under the MIT License. See [`LICENSE`](LICENSE) for the complete license text.

---

Made for Linux users who want a clear, lightweight first look at driver health.
