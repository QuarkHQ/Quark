# Build and verify Quark 4.2.0

This directory contains the source corresponding to the v4.2.0 release candidate. The official binaries were built locally and are available from the official release page. This source is available under the Quark Source-Available Terms; it is not open-source software.

## Requirements
- 64-bit Windows 10 or Windows 11 with .NET Framework 4.5 or later (including the built-in C# compiler and WPF assemblies).
- Windows PowerShell 5.1, Windows Installer and makecab.exe for packaging.
- The included icon and mark avoid the need to regenerate artwork. Optional regeneration requires Century Gothic Bold.

## Build (Command Prompt)
Run from this directory in a writable local copy:

```bat
Build.cmd
```

This creates `Quark.exe` and `quark_uninstaller.exe`. No installation or security configuration change is required for compilation.

To build the MSI and setup wrapper, choose a new output filename:

```bat
powershell -NoProfile -File Build-Installer.ps1 -PayloadDirectory . -OutputMsi Quark-4.2.0-local.msi -Version 4.2.0
Build-Setup.cmd Quark-4.2.0-local.msi
```

## Verification
The built-in self-tests use simulated scenarios and do not run real malware. Run with `start /wait` to wait for the GUI executable and check its exit code (0 means success):

```bat
start /wait Quark.exe --selftest
start /wait Quark.exe --selftest --reports-history
start /wait Quark.exe --selftest --recommendations
start /wait Quark.exe --selftest --new-features
start /wait Quark.exe --selftest --ui-matrix
start /wait Quark.exe --selftest --tray-lifecycle
start /wait Quark.exe --selftest --welcome-choice
start /wait Quark.exe --selftest --update-handoff
start /wait QuarkSetup.exe --selftest
```

A successful build or test does not establish that a device is safe. Builds are not guaranteed byte-for-byte reproducible; compare official release binaries against the published SHA-256 manifest. The official installer is unsigned; checksums do not authenticate publisher identity. The 4.1-to-4.2 installation upgrade was tested on the maintainer's device. Live discovery and installer handoff to a future public update remain unverified.
