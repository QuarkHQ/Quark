# Build and verify Quark 3.0.2

This directory contains the build inputs for the final 3.0.2 release, including
the welcome guide, setup launcher, MSI builder and uninstall launcher.
The included README.txt is the exact installer payload documentation, which
predates public source availability. The root LICENSE.txt governs source
availability.

Requirements: 64-bit Windows, Windows PowerShell and the .NET Framework 4.x
C# compiler and WPF assemblies shipped with supported Windows installations.
No external packages or secret credentials are required. The supplied icon
files are included; regenerating them is not necessary (the optional icon
generator requires Century Gothic Bold on your machine).

From this directory, run in PowerShell:

    .\Build.cmd
    $test = Start-Process .\Quark.exe -ArgumentList '--selftest' -Wait -PassThru
    $test.ExitCode

Exit code 0 indicates the built-in self-test passed. The test does not request
administrative elevation or intentionally change the user's protection settings.

Optional: build the MSI and modern setup for local, authorized verification:

    .\Build-Installer.ps1 -PayloadDirectory . -OutputMsi .\Quark-v3.0.2.msi -Version 3.0.2
    .\Build-Setup.cmd .\Quark-v3.0.2.msi

The MSI builder generates a unique package identifier, and compiler/environment
differences can affect binaries. A local build is not necessarily byte-identical
to the official download. SHA-256 checksums in releases verify downloaded bytes
against published checksums, not the source-to-binary relationship.

Do not install a verification build over an existing Quark installation.
Use an isolated authorized test environment if installation is necessary.
Official downloads: https://github.com/pushkar-raj17/Quark/releases

Review the root LICENSE.txt before proceeding. No general reuse or redistribution
permission is granted by this reference build.
