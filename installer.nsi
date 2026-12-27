Unicode true
!include "MUI2.nsh"
!define NAME "فريق الفحص"
!define ID "FareeqFahs"
!define VERSION "1.0.0"
!ifndef SEP
  !define SEP "/"
!endif
Name "${NAME}"
OutFile "${OUT}"
InstallDir "$PROGRAMFILES64\${ID}"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
VIProductVersion "1.0.0.0"
VIAddVersionKey "ProductName" "Fareeq Al-Fahs"
VIAddVersionKey "FileDescription" "Fareeq Al-Fahs setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "-"
!define MUI_ICON "launcher/icon.ico"
!define MUI_UNICON "launcher/icon.ico"
!define MUI_FINISHPAGE_RUN "$INSTDIR\${ID}.exe"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Arabic"

Section
  SetShellVarContext all
  SetRegView 64
  # an upgrade replaces only the program; the person's rules, settings, quarantine and reports live elsewhere
  RMDir /r "$INSTDIR\app"
  RMDir /r "$INSTDIR\runtime"
  SetOutPath "$INSTDIR"
  File /r "${STAGE}${SEP}*.*"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateShortcut "$SMPROGRAMS\${NAME}.lnk" "$INSTDIR\${ID}.exe"
  CreateShortcut "$DESKTOP\${NAME}.lnk" "$INSTDIR\${ID}.exe"
  !define UN "Software\Microsoft\Windows\CurrentVersion\Uninstall\${ID}"
  WriteRegStr HKLM "${UN}" "DisplayName" "${NAME}"
  WriteRegStr HKLM "${UN}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UN}" "DisplayIcon" "$INSTDIR\${ID}.exe"
  WriteRegStr HKLM "${UN}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegDWORD HKLM "${UN}" "NoModify" 1
  WriteRegDWORD HKLM "${UN}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetShellVarContext all
  SetRegView 64
  Delete "$SMPROGRAMS\${NAME}.lnk"
  Delete "$DESKTOP\${NAME}.lnk"
  RMDir /r "$INSTDIR\app"
  RMDir /r "$INSTDIR\runtime"
  Delete "$INSTDIR\${ID}.exe"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${ID}"
SectionEnd
