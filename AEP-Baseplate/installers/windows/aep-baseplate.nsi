; NLA Baseplate Windows Setup EXE (NSIS)
; Registers Apps list uninstall entry, Desktop + Start Menu shortcuts,
; .nlab file association, user Path entry, background service and auto-opens NLA Baseplate.

Unicode true
!include "FileFunc.nsh"
!include "WinMessages.nsh"

!define APP_NAME "NLA Baseplate"
!define APP_VERSION "0.1.0"
!define PUBLISHER "New Lisbon Agency"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\NlaBaseplate"

!ifndef BASEPLATE_ICON
  !define BASEPLATE_ICON "..\..\shell\icons\icon.ico"
!endif

Name "${APP_NAME}"
OutFile "AEP-Baseplate-Setup.exe"
InstallDir "$LOCALAPPDATA\NLA Baseplate"
RequestExecutionLevel user
Icon "${BASEPLATE_ICON}"
UninstallIcon "${BASEPLATE_ICON}"

VIProductVersion "0.1.0.0"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "CompanyName" "${PUBLISHER}"
VIAddVersionKey "FileDescription" "NLA Baseplate Windows Setup"
VIAddVersionKey "FileVersion" "0.1.0.0"
VIAddVersionKey "LegalCopyright" "Copyright (c) 2026 New Lisbon Agency"
!ifdef BASEPLATE_BUILD_SALT
  VIAddVersionKey "Comments" "build-${BASEPLATE_BUILD_SALT}"
!endif

Var NO_AUTO_START

Function .onInit
  StrCpy $NO_AUTO_START "0"
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/SILENT" $R1
  IfErrors +2 0
    SetSilent silent
  ClearErrors
  ${GetOptions} $R0 "/NOSTART" $R1
  IfErrors +2 0
    StrCpy $NO_AUTO_START "1"
FunctionEnd

Page instfiles
UninstPage instfiles

Section "Install"
  SetOutPath "$INSTDIR"
  File "baseplate-shell.exe"
  File "baseplate.exe"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  ; 1. Register Uninstall entry in Windows Apps list
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "${PUBLISHER}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\baseplate-shell.exe"
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1

  ; 2. Create Desktop and Start Menu shortcuts
  CreateDirectory "$SMPROGRAMS\NLA Baseplate"
  CreateShortcut "$DESKTOP\NLA Baseplate.lnk" "$INSTDIR\baseplate-shell.exe" "" "$INSTDIR\baseplate-shell.exe" 0
  CreateShortcut "$SMPROGRAMS\NLA Baseplate\NLA Baseplate.lnk" "$INSTDIR\baseplate-shell.exe" "" "$INSTDIR\baseplate-shell.exe" 0
  CreateShortcut "$SMPROGRAMS\NLA Baseplate\Uninstall NLA Baseplate.lnk" "$INSTDIR\uninstall.exe"

  ; 3. Associate .nlab files with NLA Baseplate Allow screen
  WriteRegStr HKCU "Software\Classes\.nlab" "" "NlaBaseplate.Bundle"
  WriteRegStr HKCU "Software\Classes\.nlab" "Content Type" "application/x-aep-baseplate-bundle"
  WriteRegStr HKCU "Software\Classes\NlaBaseplate.Bundle" "" "NLA Baseplate Signed App Bundle"
  WriteRegStr HKCU "Software\Classes\NlaBaseplate.Bundle\DefaultIcon" "" '"$INSTDIR\baseplate-shell.exe",0'
  WriteRegStr HKCU "Software\Classes\NlaBaseplate.Bundle\shell\open\command" "" '"$INSTDIR\baseplate-shell.exe" --open-bundle "%1"'

  ; 3b. Register $INSTDIR on HKCU\Environment Path and broadcast environment change
  nsExec::ExecToLog /TIMEOUT=25000 'powershell.exe -NoProfile -NonInteractive -InputFormat None -ExecutionPolicy Bypass -Command "$$d = $\'$INSTDIR$\'; $$p = [Environment]::GetEnvironmentVariable($\'Path$\', $\'User$\'); $$parts = @(); if ($$p) { $$parts = @($$p -split $\';$\' | Where-Object { $$_ -and ($$_ -ne $$d) }) }; [Microsoft.Win32.Registry]::SetValue($\'HKEY_CURRENT_USER\Environment$\', $\'Path$\', (($$parts + $$d) -join $\';$\'), [Microsoft.Win32.RegistryValueKind]::ExpandString)"'
  SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=1000

  ; 4. Register background service
  nsExec::ExecToLog /TIMEOUT=25000 '"$INSTDIR\baseplate.exe" service install --platform windows --binary "$INSTDIR\baseplate.exe"'
  nsExec::ExecToLog /TIMEOUT=25000 'powershell.exe -NoProfile -NonInteractive -InputFormat None -ExecutionPolicy Bypass -File "$LOCALAPPDATA\NLA Baseplate\service\register-baseplate-service.ps1"'

  ; 5. Open NLA Baseplate automatically after install (unless /NOSTART was passed)
  StrCmp $NO_AUTO_START "1" +2 0
    ExecShell "open" "$INSTDIR\baseplate-shell.exe"
SectionEnd

Section "Uninstall"
  nsExec::ExecToLog /TIMEOUT=15000 'taskkill /F /T /IM baseplate-shell.exe'
  nsExec::ExecToLog /TIMEOUT=15000 'taskkill /F /T /IM baseplate.exe'
  nsExec::ExecToLog /TIMEOUT=25000 'powershell.exe -NoProfile -NonInteractive -InputFormat None -ExecutionPolicy Bypass -Command "Unregister-ScheduledTask -TaskName NlaBaseplateService -Confirm:$$false -ErrorAction SilentlyContinue"'
  nsExec::ExecToLog /TIMEOUT=25000 'powershell.exe -NoProfile -NonInteractive -InputFormat None -ExecutionPolicy Bypass -Command "$$d = $\'$INSTDIR$\'; $$p = [Environment]::GetEnvironmentVariable($\'Path$\', $\'User$\'); if ($$p) { $$kept = @($$p -split $\';$\' | Where-Object { $$_ -and ($$_ -ne $$d) }); [Microsoft.Win32.Registry]::SetValue($\'HKEY_CURRENT_USER\Environment$\', $\'Path$\', ($$kept -join $\';$\'), [Microsoft.Win32.RegistryValueKind]::ExpandString) }"'
  SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=1000
  Delete "$DESKTOP\NLA Baseplate.lnk"
  RMDir /r "$SMPROGRAMS\NLA Baseplate"
  DeleteRegKey HKCU "${UNINSTALL_KEY}"
  DeleteRegKey HKCU "Software\Classes\.nlab"
  DeleteRegKey HKCU "Software\Classes\NlaBaseplate.Bundle"
  Delete "$INSTDIR\baseplate-shell.exe"
  Delete "$INSTDIR\baseplate.exe"
  Delete "$INSTDIR\uninstall.exe"
  RMDir /r "$INSTDIR\service"
  RMDir "$INSTDIR"
SectionEnd
