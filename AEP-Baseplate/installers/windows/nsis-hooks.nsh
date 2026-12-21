; Tauri 2 NSIS hooks for NLA Baseplate
!macro NSIS_HOOK_POSTINSTALL
  CreateDirectory "$SMPROGRAMS\NLA Baseplate"
  CreateShortcut "$DESKTOP\NLA Baseplate.lnk" "$INSTDIR\baseplate-shell.exe" "" "$INSTDIR\baseplate-shell.exe" 0
  CreateShortcut "$SMPROGRAMS\NLA Baseplate\NLA Baseplate.lnk" "$INSTDIR\baseplate-shell.exe" "" "$INSTDIR\baseplate-shell.exe" 0
  WriteRegStr HKCU "Software\Classes\.nlab" "" "NlaBaseplate.Bundle"
  WriteRegStr HKCU "Software\Classes\NlaBaseplate.Bundle\shell\open\command" "" '"$INSTDIR\baseplate-shell.exe" --open-bundle "%1"'
  nsExec::ExecToLog '"$INSTDIR\baseplate.exe" service install --platform windows --binary "$INSTDIR\baseplate.exe"'
  Exec "$INSTDIR\baseplate-shell.exe"
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  Delete "$DESKTOP\NLA Baseplate.lnk"
  RMDir /r "$SMPROGRAMS\NLA Baseplate"
  DeleteRegKey HKCU "Software\Classes\.nlab"
  DeleteRegKey HKCU "Software\Classes\NlaBaseplate.Bundle"
!macroend
