<div align="center">

# DriverLens

### Linux Driver Health Checker

A lightweight, read-only check for Linux hardware drivers and firmware warnings.

![Linux](https://img.shields.io/badge/platform-Linux-222222?logo=linux&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-success)
![Mode](https://img.shields.io/badge/mode-read--only-blue)
![Version](https://img.shields.io/badge/version-0.1.0-informational)

**No pip. No heavyweight dependencies. No root required for a normal scan.**

</div>

---

DriverLens helps you understand which PCI and USB devices have a driver attached, whether the current boot's kernel journal reports firmware or driver-probe problems, and what deserves a closer look.

## Why DriverLens?

Linux usually loads drivers automatically, but diagnosing a device that has no sound, Wi-Fi, Bluetooth, graphics acceleration, or USB support can be confusing. DriverLens gathers several useful signals into one small report and labels them as **OK**, **INFO**, **WARN**, or **FAIL**.

It is designed to be conservative: **a device without a directly bound driver is not automatically marked as broken.** USB drivers are often attached to individual interfaces rather than to the parent USB device. A kernel warning can also be transient or unrelated to a currently used device.

## Quick install

1. Download `DriverLens-0.1.0.zip` from the [Releases](https://github.com/abduali-sec/DriverLens/releases) page.
2. Extract the archive.
3. Open a terminal in the extracted `DriverLens-0.1.0` folder.
4. Run:

```bash
chmod +x install.sh
./install.sh
```

5. Start the checker:

```bash
driverlens
```

The installer puts the application in `~/.local/share/driverlens/app` and the command in `~/.local/bin/driverlens`. It does not use `sudo`. Add `~/.local/bin` to your PATH if your shell cannot find the command.

### Run without installing

After extracting the ZIP:

```bash
python3 driverlens.py
```

Or:

```bash
python3 -m driverlens
```

## Requirements

- Linux with `/sys` mounted (standard on normal Linux installations).
- Python 3.9 or newer.
- `journalctl` is optional; without it, hardware detection still works but kernel journal checks are unavailable.
- `unzip` is needed only to extract the ZIP release. A TAR.GZ archive can be extracted with `tar`.

No package-manager-specific dependencies are required. The tool is intended for Arch Linux, CachyOS, Gentoo, Debian, Ubuntu, Linux Mint, Fedora, openSUSE, and other distributions with Python 3.

## What it checks

| Area | What DriverLens inspects | How to interpret it |
|---|---|---|
| PCI devices | Device IDs, class, modalias and the device's own driver link in sysfs | Bound driver is a useful signal; no binding is shown as informational, not an automatic failure |
| USB devices | USB device count and interface-level driver bindings | Parent devices and interfaces are counted separately |
| Loaded modules | Current module count from `/proc/modules` or `/sys/module` | A count only; it does not decide that a module is good or bad by name |
| Firmware | Current-boot kernel journal messages that look like firmware-load failures | Warning for investigation; not proof of a broken device |
| Driver probes | Current-boot kernel messages matching common probe-failure patterns | Warning for investigation; inspect the original journal for context |
| System | Distribution label, kernel release and architecture | Context for troubleshooting |

## Commands

```bash
driverlens                         # concise health check
driverlens --doctor                # same as the default scan
driverlens --verbose               # list PCI devices and matched kernel events
driverlens --json                  # print the full report as JSON
driverlens --save-report report.json  # save a private local JSON report
driverlens --version               # show version
driverlens --help                  # show all options
```

A saved report is created with owner-only permissions (`0600`). The report contains hardware IDs and driver names, but does not collect usernames, passwords, IP/MAC addresses, shell history, environment variables, personal files, or complete system logs.

## Status meanings

- **OK** — no known warning pattern was found in the inspected sources.
- **INFO** — useful context, unavailable optional information, or a device with no direct binding; not necessarily a problem.
- **WARN** — possible firmware-load or driver-probe issue was found in the current boot journal.
- **FAIL** — DriverLens could not inspect the required sysfs device information.

These are triage labels, not a certified hardware health score. A clean result does not prove every driver is optimal or every device works correctly.

## Uninstall

```bash
./uninstall.sh
```

Uninstall removes the program and launcher. Reports saved manually at paths you selected are not removed.

## Development and tests

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile driverlens.py driverlens/*.py
bash -n install.sh uninstall.sh
```

The tests use synthetic sysfs fixtures; they do not modify real devices or load/unload modules.

## Safety model

DriverLens is strictly read-only. It does not install, remove, reload, blacklist, or bind drivers; modify kernel parameters; change firmware; alter bootloader settings; or run package-manager operations. It never uploads scan data. Do not run it with `sudo` unless you specifically need to inspect protected system journal entries; ordinary hardware detection does not require root.

## Project status

**0.1.0 — Initial public prototype.** DriverLens is a diagnostic aid, not a replacement for distribution support tools or a hardware vendor's diagnostics. Detection patterns and hardware coverage will improve through testing on more machines.

## License

No license has been selected yet. Until a license is added, do not assume that the source is offered for unrestricted reuse or redistribution.

---

Made for Linux users who want a clear first look at driver health without a heavyweight suite.
