<div align="center">

# DriverLens

### Linux Driver Health & Compatibility Analyzer

**See what Linux detected, which driver is attached, and whether candidate modules match your running kernel.**

![Linux](https://img.shields.io/badge/platform-Linux-222222?logo=linux&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-success)
![Mode](https://img.shields.io/badge/mode-read--only-blue)
![Version](https://img.shields.io/badge/version-0.3.0-informational)

[**Download latest release**](https://github.com/abduali-sec/DriverLens/releases/latest) · [Quick install](#quick-install) · [Compatibility analysis](#driver-compatibility-analysis) · [Report a problem](https://github.com/abduali-sec/DriverLens/issues)

</div>

---

DriverLens is a lightweight Linux utility for hardware inventory, driver diagnostics and kernel-module compatibility triage. It helps answer four practical questions:

1. **What PCI and USB hardware did Linux detect?**
2. **Which driver is currently attached to each device or USB interface?**
3. **Did the current boot log report firmware or driver-probe problems?**
4. **For an unbound device, does the current kernel's module alias database contain a candidate whose `vermagic` matches the running kernel?**

DriverLens uses Python's standard library and Linux sysfs. No `pip`, database, daemon, telemetry or heavyweight GUI is required. Normal scans are read-only and do not require root.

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

1. Download **`DriverLens-0.3.0.zip`** from the [latest GitHub Release](https://github.com/abduali-sec/DriverLens/releases/latest).
2. Extract it and open a terminal in the extracted `DriverLens-0.3.0` directory.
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

## What it checks

| Area | What is inspected | How to interpret it |
|---|---|---|
| PCI hardware | Hardware IDs, class, revision, subsystem IDs, modalias and direct driver binding | A bound driver is useful evidence; an unbound device needs context |
| USB hardware | USB vendor/product IDs and interface-level driver bindings | USB drivers commonly bind to interfaces rather than parent devices |
| Driver metadata | Bound driver, associated module, module candidates and `vermagic` when available | Candidates are hints; a match does not guarantee hardware function |
| Kernel modules | Loaded module count and presence of `/lib/modules/$(uname -r)` | A missing tree can happen in containers or custom systems |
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
| `driverlens --json` | Print the full basic report as JSON |
| `driverlens --save-report report.json` | Save a local JSON report with owner-only permissions |
| `driverlens --html-report report.html` | Save a self-contained HTML report with owner-only permissions |
| `driverlens --compatibility --html-report compatibility.html` | Save a compatibility report as HTML |
| `driverlens --version` | Show the installed version |
| `driverlens --help` | Show all options |

### Example: inspect a report

```bash
driverlens --compatibility --verbose

driverlens --compatibility --save-report ~/driverlens-report.json \
  --html-report ~/driverlens-report.html
```

Open the HTML file in a browser. It is self-contained and works offline. Saved reports are created with owner-only file permissions (`0600`). Review hardware IDs and product labels before sharing a report.

## Status meanings

The main health summary uses:

- **OK** — no known warning pattern was found in the inspected sources.
- **INFO** — useful context, unavailable optional information, an unbound device or a module-tree note; this does not necessarily indicate a problem.
- **WARN** — possible firmware-load or driver-probe issue was found in the current boot journal.
- **FAIL** — required sysfs device information could not be inspected.

The separate compatibility summary uses `OK`, `INFO` or `WARN`. A candidate mismatch or no alias match is a reason to investigate, not a definitive diagnosis. Exit code for `--compatibility` is `1` when compatibility status is `WARN`, `0` for `OK`/`INFO`, and `2` for a fatal CLI/report error.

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
- Reports may include PCI/USB hardware IDs, product labels, driver names and matched kernel log lines. Review them before sharing.

See [SECURITY.md](SECURITY.md) for the security policy.

## Project status

**0.3.0 — Driver Compatibility Analyzer.** DriverLens is an early diagnostic aid, not a replacement for distribution support tools, vendor diagnostics or hands-on troubleshooting.

## License

No license has been selected yet. Until a license is added, do not assume that the source is offered for unrestricted reuse or redistribution.

---

Made for Linux users who want a clear, lightweight first look at driver health.
