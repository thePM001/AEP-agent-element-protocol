# Clean-machine Windows verification harness for BASEPLATE-030.
$ErrorActionPreference = 'Stop'

$UninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\NlaBaseplate'
if (-not (Test-Path $UninstallKey)) { throw "Missing Apps list Uninstall key: $UninstallKey" }
$Props = Get-ItemProperty $UninstallKey
$ActualName = $Props.DisplayName
if ($ActualName -ne 'NLA Baseplate') { throw "Unexpected DisplayName: $ActualName" }
if (-not $Props.UninstallString) { throw "Missing UninstallString" }

$DesktopDir = [Environment]::GetFolderPath('Desktop')
$ProgramsDir = [Environment]::GetFolderPath('Programs')
$DesktopLink = Join-Path $DesktopDir 'NLA Baseplate.lnk'
$StartMenuLink = Join-Path $ProgramsDir 'NLA Baseplate\NLA Baseplate.lnk'
if (-not (Test-Path $DesktopLink)) { throw "Missing Desktop shortcut: $DesktopLink" }
if (-not (Test-Path $StartMenuLink)) { throw "Missing Start Menu shortcut: $StartMenuLink" }

$AssocProps = Get-ItemProperty 'HKCU:\Software\Classes\NlaBaseplate.Bundle\shell\open\command'
$AssocCmd = $AssocProps.'(default)'
if ($AssocCmd -notmatch '--open-bundle') { throw "Invalid .nlab open command: $AssocCmd" }

$Proc = Get-Process -Name 'baseplate-shell' -ErrorAction SilentlyContinue
if (-not $Proc) { throw "NLA Baseplate did not auto-open after install" }

Write-Output "BASEPLATE-030 WINDOWS VERIFY PASS"
