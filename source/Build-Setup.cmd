@echo off
setlocal
cd /d "%~dp0"
if "%~1"=="" exit /b 2
set "FW=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319"
if not exist "%FW%\csc.exe" exit /b 1
"%FW%\csc.exe" /nologo /target:winexe /platform:x64 /win32icon:Quark.ico /out:QuarkSetup.exe /resource:Setup.xaml,Setup.xaml /resource:QuarkMark.png,QuarkMark.png /resource:Quark.ico,Quark.ico /resource:"%~f1",Quark.msi /r:"%FW%\WPF\WindowsBase.dll" /r:"%FW%\WPF\PresentationCore.dll" /r:"%FW%\WPF\PresentationFramework.dll" /r:"%FW%\System.Xaml.dll" /r:"%FW%\System.Windows.Forms.dll" Setup.cs
exit /b %errorlevel%
