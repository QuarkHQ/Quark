Quark 4.2.0 (development)
Windows Security companion
==========================
Official releases: https://github.com/QuarkHQ/Quark/releases

Quark displays Microsoft Defender and Windows Firewall protection status,
requests Defender quick scans, shows TCP network endpoints and optional local
IP reputation matches, and provides per-application Windows Firewall rules.
Quark is not an independent antivirus or firewall. Windows controls protection.
A status or reputation result is not a guarantee that a device is safe.

Install on 64-bit Windows 10 or 11. Administrator approval is required for
installation and supported firewall rule changes. Normal launch does not request administrator access. The App Firewall page displays an optional administrator access button. Approval reopens Quark in an elevated session; declining leaves the ordinary session unchanged. Close Quark completely,
including its tray icon, before upgrading. The default folder is Program Files\Quark.
The modern setup is unsigned. Only obtain it from the official release page.

On first normal launch, Quark shows a short welcome guide and offers optional
Windows startup. Skip without enabling; reopen the guide in Settings.

Settings: light and navy themes, security refresh, optional tray mode,
notifications, optional Windows startup, and official release checks. Startup is off by default. Enable it from Settings after installing Quark; tray startup requires tray mode. Windows Startup Apps can override the registration. Disable startup before uninstalling or changing the installed folder. Update checks contact GitHub once
daily by default while Quark runs. Manual checks are available. Quark does not
automatically download or install updates. Disable daily checks in Settings.

Local history records observed protection changes, scan states and Quark
firewall actions, not browsing history or IP addresses. It retains up to
500 entries for 30 days while the app is running, and can be paused or cleared.
Optional IP reputation data is downloaded only when enabled; IP comparisons
occur on this device, and connection metadata is not uploaded for lookup.
App firewall changes require administrator authorization and confirmation.
Restore any unwanted Quark blocking rules before uninstalling. Uninstallation
does not delete Windows firewall rules or local Quark preferences/history.

For bugs, open an issue on the official repository. Do not post private
connection details, threat filenames, credentials, or other personal data.
Quark is an independent project, not affiliated with Microsoft.

Source code is not included in the public release. No permission is granted
to reuse, modify, or redistribute Quark's code or branding.

Security recommendations: read-only suggestions on the Overview page, based on the latest Defender, firewall and reported-threat checks. Advisory thresholds: seven days for recorded intelligence updates and fourteen days for recorded completed scans. Missing or future dates are not evidence of a problem.
Updates: installed standard-mode users may approve a verified GitHub download and open the regular setup wizard. Quark closes after successful launch. Follow the normal Windows and setup prompts. The download checksum is not a publisher signature. Portable users can review the release separately. What's new appears after the version changes for returning users and is available from Settings > About Quark.

Security reports: from Security audit, preview and save a local text summary of the latest completed check. Reports exclude device identifiers, connection details, executable paths, threat names and raw activity entries. Activity history can be searched and filtered to show warnings, reported threats and unavailable checks only.

Connection details and alerts include contextual recommendations. Reputation matches are signals to review, not proof of malware.
