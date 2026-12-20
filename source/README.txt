Quark 3.1.0
Windows Security companion
==========================
Official releases: https://github.com/pushkar-raj17/Quark/releases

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
