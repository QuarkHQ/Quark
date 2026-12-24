param(
 [Parameter(Mandatory=$true)][string]$PayloadDirectory,
 [Parameter(Mandatory=$true)][string]$OutputMsi,
 [string]$Version="4.1.0",
 [string]$Edition=""
)
$ErrorActionPreference="Stop"
$PayloadDirectory=(Resolve-Path $PayloadDirectory).Path
$OutputMsi=[IO.Path]::GetFullPath($OutputMsi)
if(Test-Path -LiteralPath $OutputMsi){throw "Output already exists: $OutputMsi"}
if($Version -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,5}$'){throw "MSI requires a numeric major.minor.build version."}
# Keep the UpgradeCode stable. The 2.4.3 component IDs replace the old file keypaths and must remain stable for future versions.
$UpgradeCode="{9F34DCA2-9C99-43FE-AEC3-0840D6DE6F64}"
$AppComponent="{77836CB1-B5C1-48AF-A50C-FE47C8B0A72F}"
$DocComponent="{CFD46798-4F32-4B80-8BED-E8143CF018CE}"
$UninstallComponent="{0BB76140-5959-4409-A6BC-3EE5207CA141}"
# Product code is stable for this released version, and distinct for each new version.
$sha=[Security.Cryptography.SHA256]::Create()
try {$hash=$sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("PRAG Secure x64 MSI "+$Version));$codeBytes=New-Object byte[] 16;[Array]::Copy($hash,$codeBytes,16);$ProductCode=([guid]::new($codeBytes)).ToString("B").ToUpperInvariant()}finally{$sha.Dispose()}
$PackageCode=([guid]::NewGuid()).ToString("B").ToUpperInvariant()
$Temp=Join-Path ([IO.Path]::GetDirectoryName($OutputMsi)) ("msi-build-"+[guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $Temp | Out-Null
$Exe=Join-Path $PayloadDirectory "Quark.exe"
$Readme=Join-Path $PayloadDirectory "README.txt"
$Icon=Join-Path $PayloadDirectory "Quark.ico"
$Uninstaller=Join-Path $PayloadDirectory "quark_uninstaller.exe"
foreach($path in @($Exe,$Readme,$Icon,$Uninstaller)){if(!(Test-Path -LiteralPath $path -PathType Leaf)){throw "Missing $path"}}
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class PragMsi {
 [DllImport("msi.dll",CharSet=CharSet.Unicode)] public static extern uint MsiOpenDatabase(string file,IntPtr mode,out uint handle);
 [DllImport("msi.dll",CharSet=CharSet.Unicode)] public static extern uint MsiDatabaseImport(uint db,string folder,string name);
 [DllImport("msi.dll",CharSet=CharSet.Unicode)] public static extern uint MsiDatabaseOpenView(uint db,string query,out uint view);
 [DllImport("msi.dll")] public static extern uint MsiViewExecute(uint view,uint record);
 [DllImport("msi.dll")] public static extern uint MsiViewFetch(uint view,out uint record);
 [DllImport("msi.dll")] public static extern uint MsiCreateRecord(uint fields);
 [DllImport("msi.dll",CharSet=CharSet.Unicode)] public static extern uint MsiRecordSetString(uint record,uint field,string value);
 [DllImport("msi.dll",CharSet=CharSet.Unicode)] public static extern uint MsiRecordSetStream(uint record,uint field,string file);
 [DllImport("msi.dll")] public static extern uint MsiDatabaseCommit(uint db);
 [DllImport("msi.dll",CharSet=CharSet.Unicode)] public static extern uint MsiGetSummaryInformation(uint db,string file,uint updates,out uint summary);
 [DllImport("msi.dll",CharSet=CharSet.Unicode)] public static extern uint MsiSummaryInfoSetProperty(uint summary,uint property,uint type,int value,IntPtr date,string text);
 [DllImport("msi.dll")] public static extern uint MsiSummaryInfoPersist(uint summary);
 [DllImport("msi.dll")] public static extern uint MsiCloseHandle(uint handle);
}
"@
function Check([uint32]$Result,[string]$Action){if($Result -ne 0){throw "$Action failed with Windows Installer error $Result"}}
function Table([string]$Name,[string]$Columns,[string]$Types,[string]$Keys,[string[]]$Rows){
 $lines=@($Columns.Replace('|',"`t"),$Types.Replace('|',"`t"),("$Name|$Keys").Replace('|',"`t"))
 foreach($row in $Rows){$lines+=$row.Replace('|',"`t")}
 $file="$Name.idt"
 [IO.File]::WriteAllLines((Join-Path $Temp $file),$lines,[Text.Encoding]::ASCII)
 Check ([PragMsi]::MsiDatabaseImport($Db,$Temp,$file)) "Import $Name"
}
function Stream([string]$Sql,[string]$Name,[string]$Path){
 [uint32]$view=0
 Check ([PragMsi]::MsiDatabaseOpenView($Db,$Sql,[ref]$view)) "Open stream insertion"
 $record=[PragMsi]::MsiCreateRecord(2)
 try {
  Check ([PragMsi]::MsiRecordSetString($record,1,$Name)) "Set stream name"
  Check ([PragMsi]::MsiRecordSetStream($record,2,$Path)) "Set stream data"
  Check ([PragMsi]::MsiViewExecute($view,$record)) "Insert stream"
 } finally { [void][PragMsi]::MsiCloseHandle($record);[void][PragMsi]::MsiCloseHandle($view) }
}
$ddf=@(
 '.OPTION EXPLICIT','.Set Cabinet=on','.Set Compress=on','.Set CompressionType=MSZIP',
 '.Set CabinetNameTemplate=payload.cab',('.Set DiskDirectoryTemplate="'+$Temp+'"'),'.Set MaxDiskSize=0',
 ('"'+$Exe+'" PragExe'),('"'+$Readme+'" PragReadme'),('"'+$Uninstaller+'" QuarkUninstaller'))
[IO.File]::WriteAllLines((Join-Path $Temp "payload.ddf"),$ddf,[Text.Encoding]::ASCII)
Push-Location $Temp
try { & "$env:WINDIR\System32\makecab.exe" /F "$Temp\payload.ddf" | Out-Host; if($LASTEXITCODE -ne 0){throw "Cabinet creation failed"} } finally { Pop-Location }
[uint32]$Db=0
Check ([PragMsi]::MsiOpenDatabase($OutputMsi,[IntPtr]3,[ref]$Db)) "Create installer database"
try {
 Table Property 'Property|Value' 's72|l0' 'Property' @(
  "ProductCode|$ProductCode","UpgradeCode|$UpgradeCode","ProductVersion|$Version",
  'ProductName|Quark','Manufacturer|Quark','ProductLanguage|1033','ALLUSERS|1',
  'ARPCONTACT|Quark','ARPCOMMENTS|Windows Security companion - restore Quark blocks before uninstalling.',
  'ARPPRODUCTICON|Quark.ico','ARPNOMODIFY|1','SecureCustomProperties|OLDPRAG;NEWERPRAG;INSTALLFOLDER',
  'DefaultUIFont|PragFont')
 Table Directory 'Directory|Directory_Parent|DefaultDir' 's72|S72|l255' 'Directory' @(
  'TARGETDIR||SourceDir','ProgramFiles64Folder|TARGETDIR|.','INSTALLFOLDER|ProgramFiles64Folder|Quark',
  'ProgramMenuFolder|TARGETDIR|.','DesktopFolder|TARGETDIR|.')
 Table Component 'Component|ComponentId|Directory_|Attributes|Condition|KeyPath' 's72|S38|s72|i2|S255|S72' 'Component' @(
  "PragApp|$AppComponent|INSTALLFOLDER|256||PragExe","PragDoc|$DocComponent|INSTALLFOLDER|256||PragReadme","QuarkUninstallApp|$UninstallComponent|INSTALLFOLDER|256||QuarkUninstaller")
 # AppSearch requires Signature even for a registry-only locator; the row stays absent for a raw registry value.
 Table Signature 'Signature|FileName|MinVersion|MaxVersion|MinSize|MaxSize|MinDate|MaxDate|Languages' 's72|s255|S20|S20|I4|I4|I4|I4|S255' 'Signature' @()
 Table AppSearch 'Property|Signature_' 's72|s72' 'Property|Signature_' @('SAVEDINSTALLFOLDER|SavedInstallPath')
 Table RegLocator 'Signature_|Root|Key|Name|Type' 's72|i2|l255|L255|I2' 'Signature_' @('SavedInstallPath|2|Software\PRAG Secure\Installer|InstallPath|18')
 # Migrate only the old default directory; retain any user-selected non-default directory.
 Table CustomAction 'Action|Type|Source|Target' 's72|i2|S72|L255' 'Action' @(
  'SetLegacyFolder|51|LEGACYDEFAULT|[ProgramFiles64Folder]PRAG Secure\',
  'SetLegacyFolderNoSlash|51|LEGACYDEFAULTNOSLASH|[ProgramFiles64Folder]PRAG Secure',
  'UseSavedFolder|51|INSTALLFOLDER|[SAVEDINSTALLFOLDER]',
 'SetArpInstallLocation|51|ARPINSTALLLOCATION|[INSTALLFOLDER]')
 Table Registry 'Registry|Root|Key|Name|Value|Component_' 's72|i2|l255|L255|L0|s72' 'Registry' @('InstallPath|2|Software\PRAG Secure\Installer|InstallPath|[INSTALLFOLDER]|PragApp')
 Table Feature 'Feature|Feature_Parent|Title|Description|Display|Level|Directory_|Attributes' 's38|S38|L64|L255|I2|i2|S72|i2' 'Feature' @(
  'Main||Quark|Windows Security companion|1|1|INSTALLFOLDER|0')
 Table FeatureComponents 'Feature_|Component_' 's38|s72' 'Feature_|Component_' @('Main|PragApp','Main|PragDoc','Main|QuarkUninstallApp')
 $exeSize=(Get-Item $Exe).Length; $docSize=(Get-Item $Readme).Length
 $fileVersion=(Get-Item $Exe).VersionInfo.FileVersion
$uninstallVersion=(Get-Item $Uninstaller).VersionInfo.FileVersion; $uninstallSize=(Get-Item $Uninstaller).Length
if($fileVersion -ne "$Version.0" -or $uninstallVersion -ne "$Version.0"){throw "Executable versions must match MSI version."}
 Table File 'File|Component_|FileName|FileSize|Version|Language|Attributes|Sequence' 's72|s72|l255|i4|S72|S20|I2|i2' 'File' @(
  "PragExe|PragApp|Quark.exe|$exeSize|$fileVersion||16384|1",
  "PragReadme|PragDoc|README.txt|$docSize|||16384|2","QuarkUninstaller|QuarkUninstallApp|quark_uninstaller.exe|$uninstallSize|$uninstallVersion||16384|3")
 Table Media 'DiskId|LastSequence|DiskPrompt|Cabinet|VolumeLabel|Source' 'i2|i4|L64|S255|S32|S72' 'DiskId' @('1|3||#payload.cab||')
 Table Shortcut 'Shortcut|Directory_|Name|Component_|Target|Arguments|Description|Hotkey|Icon_|IconIndex|ShowCmd|WkDir' 's72|s72|l128|s72|s72|S255|L255|I2|S72|I2|I2|S72' 'Shortcut' @(
 'PragStart|ProgramMenuFolder|Quark|PragApp|[#PragExe]||Open Quark||||1|INSTALLFOLDER',
 'PragDesktop|DesktopFolder|Quark|PragApp|[#PragExe]||Open Quark||||1|INSTALLFOLDER')
 Table Upgrade 'UpgradeCode|VersionMin|VersionMax|Language|Attributes|Remove|ActionProperty' 's38|S20|S20|S255|i4|S255|s72' 'UpgradeCode|VersionMin|VersionMax|Language|Attributes' @(
 "$UpgradeCode||$Version||0||OLDPRAG","$UpgradeCode|$Version|||2||NEWERPRAG")
 Table LaunchCondition 'Condition|Description' 's255|l255' 'Condition' @(
 'Installed OR VersionNT64|Quark requires 64-bit Windows.',
 'Installed OR NOT NEWERPRAG|A matching or newer Quark release is already installed.')
 Table InstallExecuteSequence 'Action|Condition|Sequence' 's72|S255|I2' 'Action' @(
 'FindRelatedProducts||25','AppSearch||50','SetLegacyFolder||60','SetLegacyFolderNoSlash||61','UseSavedFolder|NOT Installed AND NOT INSTALLFOLDER AND SAVEDINSTALLFOLDER AND SAVEDINSTALLFOLDER ~<> LEGACYDEFAULT AND SAVEDINSTALLFOLDER ~<> LEGACYDEFAULTNOSLASH|62','LaunchConditions||100','CostInitialize||800','FileCost||900','CostFinalize||1000',
 'SetArpInstallLocation|NOT Installed|1050','InstallValidate||1400','InstallInitialize||1500','RemoveExistingProducts|OLDPRAG|1510',
 'ProcessComponents||1600','UnpublishFeatures||1800','RemoveRegistryValues||2600','RemoveShortcuts||3200','RemoveFiles||3500',
 'RemoveFolders||3600','CreateFolders||3700','InstallFiles||4000','CreateShortcuts||4500','WriteRegistryValues||5000',
 'RegisterUser||6000','RegisterProduct||6100','PublishFeatures||6300','PublishProduct||6400','InstallFinalize||6600')
 Table AdminExecuteSequence 'Action|Condition|Sequence' 's72|S255|I2' 'Action' @('CostInitialize||800','FileCost||900','CostFinalize||1000','InstallValidate||1400','InstallInitialize||1500','InstallAdminPackage||3900','InstallFiles||4000','InstallFinalize||6600')
 Table InstallUISequence 'Action|Condition|Sequence' 's72|S255|I2' 'Action' @(
 'FindRelatedProducts||25','AppSearch||50','SetLegacyFolder||60','SetLegacyFolderNoSlash||61','UseSavedFolder|NOT Installed AND NOT INSTALLFOLDER AND SAVEDINSTALLFOLDER AND SAVEDINSTALLFOLDER ~<> LEGACYDEFAULT AND SAVEDINSTALLFOLDER ~<> LEGACYDEFAULTNOSLASH|62','LaunchConditions||100','CostInitialize||800','FileCost||900','CostFinalize||1000',
 'Welcome|NOT Installed|1100','ExecuteAction||1300','Complete|NOT Installed|-1')
 Table TextStyle 'TextStyle|FaceName|Size|Color|StyleBits' 's72|l32|i2|I4|I2' 'TextStyle' @(
 'PragFont|Segoe UI|9||0','PragTitle|Segoe UI|15||1')
 Table Dialog 'Dialog|HCentering|VCentering|Width|Height|Attributes|Title|Control_First|Control_Default|Control_Cancel' 's72|i2|i2|i2|i2|i4|l128|s50|S50|S50' 'Dialog' @(
 'Welcome|50|50|320|200|3|Quark Setup|Folder|Install|Cancel',
 'Complete|50|50|320|135|3|Quark Setup|Finish|Finish|Finish')
 Table Control 'Dialog_|Control|Type|X|Y|Width|Height|Attributes|Property|Text|Control_Next|Help' 's72|s50|s20|i2|i2|i2|i2|i4|S50|L0|S50|S50' 'Dialog_|Control' @(
 "Welcome|Title|Text|16|15|288|25|3||{\PragTitle}Quark $Version $Edition||",
 'Welcome|Info|Text|16|48|288|44|3||Install or upgrade Quark. Administrator approval is required. Security settings and existing firewall rules remain unchanged.||',
 'Welcome|FolderLabel|Text|16|98|288|13|3||Installation folder (edit to change):||',
 'Welcome|Folder|PathEdit|16|114|288|19|3|INSTALLFOLDER||Install|',
 'Welcome|Install|PushButton|174|170|65|18|3||Install|Cancel|',
 'Welcome|Cancel|PushButton|246|170|58|18|3||Cancel|Folder|',
 'Complete|Title|Text|16|15|288|25|3||{\PragTitle}Installation complete||',
 'Complete|Info|Text|16|48|288|40|3||Open Quark from the Start menu or desktop. Future installers with a newer version can update this installation.||',
 'Complete|Finish|PushButton|246|105|58|18|3||Finish|Finish|')
 Table ControlEvent 'Dialog_|Control_|Event|Argument|Condition|Ordering' 's72|s50|s50|l255|S255|i2' 'Dialog_|Control_|Event|Argument|Condition' @(
 'Welcome|Install|SetTargetPath|INSTALLFOLDER|1|1','Welcome|Install|EndDialog|Return|1|2','Welcome|Cancel|EndDialog|Exit|1|1','Complete|Finish|EndDialog|Return|1|1')
 Table Icon 'Name|Data' 's72|v0' 'Name' @()
 Stream 'INSERT INTO `Icon` (`Name`,`Data`) VALUES (?,?)' 'Quark.ico' $Icon
 Stream 'INSERT INTO `_Streams` (`Name`,`Data`) VALUES (?,?)' 'payload.cab' (Join-Path $Temp 'payload.cab')
 [uint32]$summary=0
 Check ([PragMsi]::MsiGetSummaryInformation($Db,$null,15,[ref]$summary)) "Create summary"
 try {
  foreach($item in @(@(2,"Installation Database"),@(3,"Quark $Version $Edition"),@(4,"Quark"),@(7,"x64;1033"),@(9,$PackageCode),@(18,"Quark native MSI builder"))){
   Check ([PragMsi]::MsiSummaryInfoSetProperty($summary,[uint32]$item[0],30,0,[IntPtr]::Zero,[string]$item[1])) "Summary $($item[0])"
  }
  Check ([PragMsi]::MsiSummaryInfoSetProperty($summary,14,3,500,[IntPtr]::Zero,$null)) "Installer version"
  Check ([PragMsi]::MsiSummaryInfoSetProperty($summary,15,3,2,[IntPtr]::Zero,$null)) "Cabinet flag"
  Check ([PragMsi]::MsiSummaryInfoPersist($summary)) "Persist summary"
 } finally { [void][PragMsi]::MsiCloseHandle($summary) }
 Check ([PragMsi]::MsiDatabaseCommit($Db)) "Commit package"
} finally { [void][PragMsi]::MsiCloseHandle($Db) }
Write-Output "Installer created at $OutputMsi"
Write-Output "UpgradeCode: $UpgradeCode; ProductCode: $ProductCode"
Write-Output "Build staging: $Temp"