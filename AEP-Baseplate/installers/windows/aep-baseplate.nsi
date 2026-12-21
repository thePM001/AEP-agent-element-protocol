; NLA Baseplate Windows Setup EXE (NSIS)
; Registers Apps list uninstall entry, Desktop + Start Menu shortcuts,
; .nlab file association, background service and auto-opens NLA Baseplate.

Unicode true
!define APP_NAME "NLA Baseplate"
!define APP_VERSION "0.1.0"
!define PUBLISHER "New Lisbon Agency"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\NlaBaseplate"

Name "${APP_NAME}"
OutFile "AEP-Baseplate-Setup.exe"
InstallDir "$LOCALAPPDATA\NLA Baseplate"
RequestExecutionLevel user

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

  ; 4. Register background service
  nsExec::ExecToLog '"$INSTDIR\baseplate.exe" service install --platform windows --binary "$INSTDIR\baseplate.exe"'
  nsExec::ExecToLog 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$LOCALAPPDATA\NLA Baseplate\service\register-baseplate-service.ps1"'

  ; 5. Open NLA Baseplate automatically after install
  Exec "$INSTDIR\baseplate-shell.exe"
SectionEnd

Section "Uninstall"
  nsExec::ExecToLog 'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Unregister-ScheduledTask -TaskName NlaBaseplateService -Confirm:$false -ErrorAction SilentlyContinue"'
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
