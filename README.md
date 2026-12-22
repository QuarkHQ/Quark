# Quark

A lightweight Windows security companion for a clearer view of your device's protection, network activity and security events.

[**Download Quark**](https://github.com/QuarkHQ/Quark/releases/latest) · [What's new in 4.0](https://github.com/QuarkHQ/Quark/releases/tag/4.0.0) · [Give feedback](https://github.com/QuarkHQ/Quark/issues)

![Quark 4.0 security overview](quark-overview.webp)

## What's new in Quark 4.0

Released on 22 December 2026, Quark 4.0 introduces a redesigned interface, improved security insights and a dedicated portable edition.

- **Redesigned experience:** A refreshed dashboard, improved navigation and accessibility, refined light and navy dark themes, and cleaner protection controls and activity history.
- **Security Alert Centre:** A dedicated view for alerts, with severity levels, timestamps, a notification bell and a compact unread indicator. Local alerts are retained for up to 30 days.
- **Security Audit:** A read-only review of Microsoft Defender, Windows Firewall, reported threats and security intelligence in one place.
- **Improved notifications:** Separate notification preferences, silent informational alerts, configurable warning sounds and an in-app warning when Windows notifications are unavailable.
- **Improved updates:** In-app update availability alerts and verified official update downloads, with installation remaining a manual choice.
- **Quark Portable:** Run Quark without a conventional installation or separate uninstaller.

[Read the full release notes](https://github.com/QuarkHQ/Quark/releases/tag/4.0.0).

## Features

| Feature | What it does |
| --- | --- |
| Security overview | Displays Microsoft Defender and Windows Firewall status, reported threats and software updates. |
| Virus & threat protection | Displays Defender protection and intelligence information, requests quick scans and presents reported results. |
| Network monitoring | Displays live IPv4 and IPv6 TCP endpoints, with application search, connection states and risk filters. |
| IP reputation | Optionally checks IP addresses against Spamhaus DROP datasets downloaded to the device; comparisons are local. |
| Firewall management (beta) | Creates and manages supported per-application outbound Windows Firewall rules. |
| Security activity | Records local security events and alerts, with optional background monitoring. |
| System tray and startup | Supports optional Windows sign-in startup, system tray operation and a first-run tour. |
| Software updates | Provides manual and optional daily release checks, update alerts and user-initiated downloads. |

## Screenshots

### Virus & threat protection

![Quark 4.0 virus and threat protection](quark-protection.webp)

### Network activity

![Quark 4.0 network activity with simulated connection and risk examples](quark-network-demo.png)

*Illustrative network preview with simulated connections and risk labels (AI-edited); these are not actual detections or assessments of the displayed applications or IP addresses.*

Protection status and network reputation results vary by device and do not guarantee safety.

### Application firewall (beta)

Quark lets you manage supported outbound Windows Firewall rules for individual executable files. Administrator approval is required for changes.

![Quark 4.0 application firewall with illustrative rule states](quark-firewall-demo.png)

*AI-edited preview with simulated rule states and example executable paths; these are not actual restrictions on the displayed applications.*

**What does the Quark rule column mean?**

| Status | Meaning |
| --- | --- |
| No Quark rule | Quark has not created its own outbound block rule for the selected executable. Other Windows Firewall rules or administrator policies may still restrict access. |
| Blocked | Quark has created an outbound block rule for the selected executable. The block covers outbound traffic, including LAN traffic, subject to Windows Firewall enforcement and administrator policies. |

**Block network access** creates Quark's own outbound block rule for the selected executable. **Restore access** removes only that rule; it does not override other firewall rules or guarantee connectivity. Security and system applications are not editable.

## Download

Get the latest official builds from [GitHub Releases](https://github.com/QuarkHQ/Quark/releases/latest).

| Edition | Description |
| --- | --- |
| Standard installer (EXE) | Recommended for most users; includes the installation and uninstallation experience. |
| Portable edition (EXE) | Run Quark without installing it. |
| MSI installer | Alternative installation package. |
| SHA-256 checksums | Compare the downloaded files with the published hashes. |

### System requirements

- 64-bit Windows 10 or Windows 11.
- .NET Framework 4.5 or later.
- Administrator access for installation and supported firewall changes; ordinary monitoring does not require administrator access.

### Installation and upgrades

1. Download the desired edition from the official Releases page.
2. Close any running instance of Quark, including the system tray instance, before upgrading.
3. For an installed edition, run the setup and follow its prompts. Administrator approval may be required.
4. For the portable edition, run the portable executable instead of installing Quark.

The installer is unsigned. Release checksums help confirm that files match the published release, but they do not replace code signing or an independent security audit.

### Startup and background monitoring

Windows startup is off by default. The first-run tour offers an optional startup setting. You can change startup and system tray preferences, or reopen the tour, in Settings. Windows Startup Apps can override the registration.

## Privacy and limitations

Quark complements Windows Security; it is not an independent antivirus or firewall. Microsoft Defender and Windows Firewall remain responsible for protection, threat detection and remediation.

- Security activity history is stored locally. Browsing history and remote IP addresses are not included in that history.
- IP reputation datasets are optional, and IP comparisons are performed locally.
- A successful security audit or an IP address with no listing does not establish that a device or connection is safe.
- Release checks can be paused. Update downloads require user action, and downloaded updates must be installed manually.
- Quark is independently developed and is not affiliated with Microsoft.

## Release validation

According to the 4.0 release notes, automated tests and live desktop monitoring passed. Installation, upgrade behaviour and live notification delivery still require final verification. Please report any unexpected behaviour.

## Source availability

Quark is source-available, not open-source software. The published [source](source/) currently corresponds to version 3.0.2, while the latest binary release is version 4.0.0.

The [Quark Source-Available Terms](LICENSE.txt) govern review and permitted use. Reuse, redistribution, derivative products and rebranding are not generally permitted; refer to the licence for exact terms.

[Build and verification instructions](source/BUILD.md) describe how to compile the published source. Builds are not guaranteed to be byte-for-byte reproducible. The availability of older source does not independently verify the current release binaries.

## Development

Quark is an independently maintained project developed with substantial AI assistance from ChatGPT, alongside human-directed product design, testing and release management. The project is actively evolving, and constructive independent technical feedback is welcome.

## Feedback and security

- [Report bugs or suggest features](https://github.com/QuarkHQ/Quark/issues).
- For suspected vulnerabilities, follow the [security reporting policy](SECURITY.md).

Please omit credentials, private device identifiers, connection details and sensitive threat filenames from public reports.
