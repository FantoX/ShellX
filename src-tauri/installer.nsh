; The Electron version of ShellX uses the same shortcut names, and its
; uninstaller deletes them by the name in its registry key. Rename its shortcuts
; and that entry, so both versions can be started and removed on their own.
!ifndef ELECTRON_KEY
  !define ELECTRON_KEY "Software\c19286b7-dfc7-578d-abdb-02a1b38ce364"
!endif
!define ELECTRON_NAME "${PRODUCTNAME} (previous version)"

!macro NSIS_HOOK_PREINSTALL
  ReadRegStr $0 HKCU "${ELECTRON_KEY}" "ShortcutName"
  ${If} $0 == "${PRODUCTNAME}"
    Rename "$DESKTOP\${PRODUCTNAME}.lnk" "$DESKTOP\${ELECTRON_NAME}.lnk"
    Rename "$SMPROGRAMS\${PRODUCTNAME}.lnk" "$SMPROGRAMS\${ELECTRON_NAME}.lnk"
    WriteRegStr HKCU "${ELECTRON_KEY}" "ShortcutName" "${ELECTRON_NAME}"
    ClearErrors
  ${EndIf}
!macroend
