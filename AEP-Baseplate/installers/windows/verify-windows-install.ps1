# Clean-machine Windows verification harness for BASEPLATE-030.
$ErrorActionPreference = 'Stop'

$UninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\NlaBaseplate'
if (-not (Test-Path $UninstallKey)) { throw "Missing Apps list Uninstall key: $UninstallKey" }
$Props = Get-ItemProperty $UninstallKey
$ActualName = $Props.DisplayName
if ($ActualName -ne 'NLA Baseplate') { throw "Unexpected DisplayName: $ActualName" }
$ActualUninstall = $Props.UninstallString
if (-not $ActualUninstall) { throw "Missing UninstallString" }
$UninstRaw = $ActualUninstall.Trim('"')
if (-not (Test-Path $UninstRaw)) { throw "UninstallString target missing: $UninstRaw" }
$ActualIcon = $Props.DisplayIcon
if ($ActualIcon -notmatch 'baseplate-shell\.exe') { throw "Unexpected DisplayIcon: $ActualIcon" }

$DesktopDir = [Environment]::GetFolderPath('Desktop')
$ProgramsDir = [Environment]::GetFolderPath('Programs')
$DesktopLink = Join-Path $DesktopDir 'NLA Baseplate.lnk'
$StartMenuLink = Join-Path $ProgramsDir 'NLA Baseplate\NLA Baseplate.lnk'
if (-not (Test-Path $DesktopLink)) { throw "Missing Desktop shortcut: $DesktopLink" }
if (-not (Test-Path $StartMenuLink)) { throw "Missing Start Menu shortcut: $StartMenuLink" }

$AssocProps = Get-ItemProperty 'HKCU:\Software\Classes\NlaBaseplate.Bundle\shell\open\command'
$AssocCmd = $AssocProps.'(default)'
if ($AssocCmd -notmatch '--open-bundle') { throw "Invalid .nlab open command: $AssocCmd" }

$InstallDir = $Props.InstallLocation
$UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$PathEntries = @()
if ($UserPath) { $PathEntries = $UserPath -split ';' }
$HasInstallDir = $false
foreach ($Entry in $PathEntries) {
  if ($Entry -eq $InstallDir) { $HasInstallDir = $true }
}
if (-not $HasInstallDir) {
  throw "InstallLocation missing from HKCU Environment Path: $InstallDir"
}

$Task = Get-ScheduledTask -TaskName 'NlaBaseplateService' -ErrorAction SilentlyContinue
if (-not $Task) { throw "Missing NlaBaseplateService scheduled task" }

$BaseplateExe = Join-Path $InstallDir 'baseplate.exe'
if (-not (Test-Path $BaseplateExe)) { throw "Missing baseplate.exe: $BaseplateExe" }
& $BaseplateExe --version | Out-Null
if ($LASTEXITCODE -ne 0) { throw "baseplate.exe --version failed with exit $LASTEXITCODE" }

# Negative control on clean Windows: wrong-signature update archive must be refused nonzero.
$TmpBad = Join-Path $env:TEMP 'baseplate-bad-update.nlab-update'
$BadBytes = New-Object byte[] 64
[System.IO.File]::WriteAllBytes($TmpBad, $BadBytes)
try {
  $ErrorActionPreference = 'Continue'
  & $BaseplateExe update verify $TmpBad --current-version 0.1.0 --target x86_64-pc-windows-msvc 2>$null
  $BadRc = $LASTEXITCODE
  $ErrorActionPreference = 'Stop'
  if ($BadRc -eq 0) { throw "Expected wrong-signature update verify to fail nonzero" }
} finally {
  $ErrorActionPreference = 'Stop'
  Remove-Item -Force -ErrorAction SilentlyContinue $TmpBad
}

$Proc = $null
for ($Try = 0; $Try -lt 20; $Try++) {
  $Proc = Get-Process -Name 'baseplate-shell' -ErrorAction SilentlyContinue
  if ($Proc) { break }
  Start-Sleep -Milliseconds 500
}
if (-not $Proc) { throw "NLA Baseplate did not auto-open after install" }

Write-Output "BASEPLATE-030 WINDOWS VERIFY PASS"
foreach ($P in $Proc) {
  & taskkill.exe /F /T /PID $P.Id 2>$null | Out-Null
}
Stop-Process -Name 'baseplate-shell' -Force -ErrorAction SilentlyContinue
Stop-Process -Name 'msedgewebview2' -Force -ErrorAction SilentlyContinue
Stop-Process -Name 'baseplate' -Force -ErrorAction SilentlyContinue
