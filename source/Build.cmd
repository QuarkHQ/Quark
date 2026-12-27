@echo off
setlocal
cd /d "%~dp0"
set "FW=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319"
if not exist "%FW%\csc.exe" set "FW=%WINDIR%\Microsoft.NET\Framework\v4.0.30319"
if not exist "%FW%\csc.exe" (
  echo Windows .NET Framework C# compiler not found.
  exit /b 1
)
"%FW%\csc.exe" /nologo /target:winexe /platform:anycpu /win32icon:Quark.ico /out:Quark.exe /resource:Dashboard.xaml,Dashboard.xaml /resource:Quark.ico,Quark.ico /r:"%FW%\WPF\WindowsBase.dll" /r:"%FW%\WPF\PresentationCore.dll" /r:"%FW%\WPF\PresentationFramework.dll" /r:"%FW%\System.Xaml.dll" /r:"%FW%\System.Management.dll" /r:"%FW%\System.Drawing.dll" /r:"%FW%\System.Web.Extensions.dll" /r:"%FW%\Microsoft.CSharp.dll" /r:"%FW%\System.Windows.Forms.dll" Program.cs ReleaseSupport.cs UpdateDownload.cs NetworkSupport.cs ActivitySupport.cs TraySupport.cs PerformanceSupport.cs StartupSupport.cs WelcomeSupport.cs AlertSupport.cs FocusFeatures.cs Recommendations.cs WhatsNew.cs SecurityReport.cs
if errorlevel 1 exit /b %errorlevel%
"%FW%\csc.exe" /nologo /target:winexe /platform:x64 /win32icon:Quark.ico /out:quark_uninstaller.exe /r:"%FW%\System.Windows.Forms.dll" Uninstaller.cs
exit /b %errorlevel%




