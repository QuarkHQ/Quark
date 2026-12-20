# Quark

A lightweight Windows security companion for a clearer view of your device's protection and network activity.

[**Download Quark**](https://github.com/pushkar-raj17/Quark/releases/latest)

![Quark security overview, showing illustrative test data](overview.png)

## Features

- Microsoft Defender and Windows Firewall protection status
- Microsoft Defender quick scan requests, outcomes and reported threat status
- Live TCP connection monitoring, search, filtering and optional IP reputation checks
- Per-application outbound Windows Firewall rules (beta)
- Local security activity history and optional background monitoring
- Optional Windows sign-in startup and system tray launch
- Light and navy-blue themes, with manual and daily official release checks


## Installation

1. Download the modern setup executable from [Releases](https://github.com/pushkar-raj17/Quark/releases/latest).
2. Exit any running Quark instance, including its system tray icon.
3. Run setup, select an installation folder and approve Windows' administrator prompt if authorized.
4. To update an earlier MSI installation, run the newer setup. A manual uninstall is not required.

![Quark setup](setup.png)

**Requirements:** 64-bit Windows 10 or 11 with .NET Framework 4.5 or later. Administrator access is required for installing and changing supported app firewall rules, not ordinary app monitoring. The setup is unsigned.

The MSI is available as a fallback. SHA-256 checksums are included with each release so you can check whether downloaded files match the published files. Checksums are not a substitute for code signing.

## Startup

The first normal launch includes a quick tour and an optional choice to enable Windows startup. Choose Not now to leave startup disabled. Reopen the tour from Settings. Startup is off by default. After installation, open Settings and enable Windows startup. Enable system tray mode first if you want Quark to start in the tray. Windows Startup Apps can override this registration. Disable startup before uninstalling or moving the installation folder; re-enable it at the new location if desired.

## Privacy and limitations

Quark is a companion to Windows Security, not an independent antivirus or firewall. Microsoft Defender and Windows Firewall remain responsible for protection. A successful check or an unlisted IP address does not establish safety.

Activity history is stored on the device; browsing history and remote IP addresses are not included. The optional IP reputation dataset is downloaded only when enabled, and comparisons are performed locally. The app checks this repository for stable releases by default while running; users can pause daily checks. It does not automatically download or install them.

Quark is independently developed and is not affiliated with Microsoft.

## Feedback

Report bugs or suggest improvements through [Issues](https://github.com/pushkar-raj17/Quark/issues). Please omit private device identifiers, connection details, credentials, or threat filenames from reports.

## Source availability

The [source](source/) for version 3.0.2 is published for security review and local build verification under the [Quark Source-Available Terms](LICENSE.txt). It is not open-source software. Reuse, redistribution, derivative products and rebranding are not generally permitted. See the licence for exact permissions, including GitHub platform rights.

[Build and verification instructions](source/BUILD.md) describe how to compile the source. Builds are not guaranteed byte-for-byte reproducible, and source publication does not independently verify official binaries. Please report suspected vulnerabilities responsibly; see [SECURITY.md](SECURITY.md).

## Development

Quark is an independently maintained project developed with substantial AI assistance from ChatGPT, with human-directed design, testing and release management.
