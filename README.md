<div align="center">

# DriverLens

### Linux Driver Health Checker

**Find out what is detected, which driver is attached, and what deserves a closer look.**

![Linux](https://img.shields.io/badge/platform-Linux-222222?logo=linux&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-success)
![Mode](https://img.shields.io/badge/mode-read--only-blue)
![Version](https://img.shields.io/badge/version-0.2.0-informational)

[**Download latest release**](https://github.com/abduali-sec/DriverLens/releases/latest) · [Quick install](#quick-install) · [Usage](#useful-commands) · [Report a problem](https://github.com/abduali-sec/DriverLens/issues)

</div>

---

DriverLens is a small Linux utility that checks hardware-to-driver bindings and common kernel firmware/driver warnings. It helps answer three practical questions:

1. **What hardware did Linux detect?**
2. **Which driver is currently attached?**
3. **Did the current boot log report a firmware or driver-probe problem?**

Version 0.2.0 adds detailed PCI/USB inventory, optional kernel-module alias hints and self-contained HTML reports. It uses Python's standard library and Linux sysfs; no `pip`, database, daemon, telemetry or heavyweight GUI is required.

## Quick install

**Arch Linux / CachyOS**

```bash
sudo pacman -S --needed unzip python
```

**Debian / Ubuntu / Linux Mint**

```bash
sudo apt install unzip python3
```

**Fedora**

```bash
sudo dnf install unzip python3
```

Then, on any supported distribution:

1. Download **`DriverLens-0.2.0.zip`** from the [latest GitHub Release](https://github.com/abduali-sec/DriverLens/releases/latest).
2. Extract it and open a terminal in the extracted `DriverLens-0.2.0` directory.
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

After extracting the archive, run either command from the project directory:

```bash
python3 driverlens.py
# or
python3 -m driverlens
```

## What it checks

| Area | What is inspected | How to interpret it |
|---|---|---|
| PCI hardware | Hardware IDs, class, revision, subsystem IDs, modalias and direct driver binding | A bound driver is a useful signal; an unbound device is informational, not automatically broken |
| USB hardware | USB vendor/product IDs and interface-level driver bindings | USB drivers often bind to interfaces, not the parent device |
| Driver metadata | Bound driver and associated kernel module when exposed by sysfs | Built-in drivers may not have a loadable module link |
| Module candidates | Optional `modprobe --resolve-alias` lookup for PCI/USB modaliases | Candidates are hints, not proof that a driver will work |
| Kernel modules | Number of loaded modules and presence of `/lib/modules/$(uname -r)` | A missing module tree can happen in containers or custom systems |
| Firmware | Current-boot kernel journal messages that look like firmware-load failures | A warning needs context; it is not proof of a defective device |
| Driver probes | Common kernel messages about failed device probes or USB enumeration | A warning may be transient or unrelated to a currently used device |

## Useful commands

| Command | Purpose |
|---|---|
| `driverlens` | Fast, concise health check |
| `driverlens --doctor` | Explicit concise diagnostic scan |
| `driverlens --verbose` | Show PCI and USB inventory plus matched kernel events |
| `driverlens --deep` | Also resolve modaliases to candidate modules using `modprobe -R` |
| `driverlens --json` | Print the complete report as JSON |
| `driverlens --save-report report.json` | Save a local JSON report |
| `driverlens --html-report report.html` | Save a self-contained HTML report |
| `driverlens --save-report report.json --html-report report.html` | Save both report formats in one scan |
| `driverlens --version` | Show the installed version |
| `driverlens --help` | Show all options |

### Deep mode

```bash
driverlens --deep --verbose
```

Deep mode asks `modprobe --resolve-alias` which module names match each available device modalias. This operation only resolves aliases: **it does not load, unload, install or remove modules**. If `modprobe` is missing or the module database is unavailable, candidate results are reported as unavailable rather than treated as a driver failure.

### HTML report

```bash
driverlens --html-report ~/driverlens-report.html
```

Open `driverlens-report.html` in a browser. The report is self-contained and works offline. Saved reports are created with owner-only file permissions (`0600`). Review hardware IDs and product labels before sharing a report.

## Status meanings

- **OK** — no known warning pattern was found in the inspected sources.
- **INFO** — useful context, unavailable optional information, a missing direct binding, or a module-tree note; this does not necessarily indicate a problem.
- **WARN** — possible firmware-load or driver-probe issue was found in the current boot journal.
- **FAIL** — required sysfs device information could not be inspected.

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
- `modprobe` is optional and used only by `--deep` for read-only alias resolution.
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
- It does not install, remove, reload, blacklist, or bind drivers.
- It does not modify kernel parameters, firmware, bootloader settings or package state.
- It does not upload scan data or run a background service.
- Normal hardware detection does not require root. Journal entries may be restricted by the system's log permissions.
- Reports may include PCI/USB hardware IDs, product labels, driver names and matched kernel log lines. Review them before sharing.

See [SECURITY.md](SECURITY.md) for the security policy.

## Project status

**0.2.0 — Device Detail & HTML Reports.** DriverLens is an early diagnostic aid, not a replacement for distribution support tools, vendor diagnostics or hands-on troubleshooting.

## License

No license has been selected yet. Until a license is added, do not assume that the source is offered for unrestricted reuse or redistribution.

---

Made for Linux users who want a clear, lightweight first look at driver health.
