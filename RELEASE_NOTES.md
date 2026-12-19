# DriverLens 0.5.0 — Kernel Security Posture Audit

DriverLens 0.5.0 expands the read-only Linux diagnostic workflow with a focused kernel security posture audit.

## What's new

- `driverlens --kernel-security` inspects kernel taint, Secure Boot, lockdown mode, module signature enforcement and module-loading policy.
- `driverlens --security-audit` runs the loaded-module audit and kernel-security audit together.
- JSON and self-contained offline HTML reports include the additional findings.
- Kernel taint bits are decoded using the documented Linux bit assignments; unknown bits are preserved for future kernels and vendor extensions.
- Missing EFI/efivarfs, securityfs or procfs data is reported as unknown/not applicable, not silently treated as disabled or clean.
- The JSON report schema is now version 5.

## Quick start

```bash
chmod +x install.sh
./install.sh

driverlens --kernel-security
driverlens --security-audit
driverlens --security-audit --save-report security-audit.json --html-report security-audit.html
```

## Safety

DriverLens remains strictly read-only. It does not modify Secure Boot variables, kernel lockdown, sysctls or module policy. It never installs, removes, loads, unloads, binds, unbinds or blacklists drivers. Disabled Secure Boot or lockdown is context-dependent and is not automatically reported as a vulnerability.

## Testing

The test suite uses synthetic `/proc` and `/sys` fixtures. It covers UEFI and legacy boot cases, missing policy interfaces, kernel-taint bit decoding, unknown future bits, report escaping, private report permissions and CLI behavior. Tests do not change the host kernel or real devices.
