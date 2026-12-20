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
- Light and navy-blue themes, with manual and daily official release checks

![Quark network activity with illustrative connections](network.png)

## Installation

1. Download the modern setup executable from [Releases](https://github.com/pushkar-raj17/Quark/releases/latest).
2. Exit any running Quark instance, including its system tray icon.
3. Run setup, select an installation folder and approve Windows' administrator prompt if authorized.
4. To update an earlier MSI installation, run the newer setup. A manual uninstall is not required.

![Quark setup](setup.png)

**Requirements:** 64-bit Windows 10 or 11 with .NET Framework 4.5 or later. Administrator access is required for installing and changing supported app firewall rules, not ordinary app monitoring. The setup is unsigned.

The MSI is available as a fallback. SHA-256 checksums are included with each release so you can check whether downloaded files match the published files. Checksums are not a substitute for code signing.

## Privacy and limitations

Quark is a companion to Windows Security, not an independent antivirus or firewall. Microsoft Defender and Windows Firewall remain responsible for protection. A successful check or an unlisted IP address does not establish safety.

Activity history is stored on the device; browsing history and remote IP addresses are not included. The optional Spamhaus DROP source is downloaded only when enabled, and comparisons are performed locally. The app checks this repository for stable releases by default while running; users can pause daily checks. It does not automatically download or install them.

Quark is independently developed and is not affiliated with Microsoft or Spamhaus.

## Feedback

Report bugs or suggest improvements through [Issues](https://github.com/pushkar-raj17/Quark/issues). Please omit private device identifiers, connection details, credentials, or threat filenames from reports.

## Distribution

This repository contains public downloads and documentation only. Quark's source code is kept private. No permission is granted to reuse, modify or redistribute its code or branding.
