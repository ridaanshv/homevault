; HomeVault Versioned Windows x64 Installer Script (NSIS 3.11)
; Target: Windows 10 (64-bit) and Windows 11 (64-bit)
; Privileges: Per-user (RequestExecutionLevel user)
; Preserves %LOCALAPPDATA%\HomeVault\config.json and dedicated vault storage on upgrade and uninstall.

Unicode true
!include "MUI2.nsh"
!include "x64.nsh"
!include "WinVer.nsh"

!define PRODUCT_NAME "HomeVault"
!define PRODUCT_VERSION "0.1.0"
!define PRODUCT_PUBLISHER "HomeVault Project"
!define PRODUCT_EXE "HomeVault.exe"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCT_NAME}"
!define WEBVIEW2_CLIENT_GUID "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"

Name "${PRODUCT_NAME} v${PRODUCT_VERSION}"
OutFile "..\..\bin\HomeVault-Setup-v${PRODUCT_VERSION}-amd64.exe"
InstallDir "$LOCALAPPDATA\Programs\${PRODUCT_NAME}"
InstallDirRegKey HKCU "Software\${PRODUCT_NAME}" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma

VIProductVersion "0.1.0.0"
VIAddVersionKey "ProductName" "${PRODUCT_NAME}"
VIAddVersionKey "CompanyName" "${PRODUCT_PUBLISHER}"
VIAddVersionKey "FileDescription" "${PRODUCT_NAME} Windows x64 Setup"
VIAddVersionKey "FileVersion" "${PRODUCT_VERSION}"
VIAddVersionKey "ProductVersion" "${PRODUCT_VERSION}"
VIAddVersionKey "LegalCopyright" "Copyright 2026 ${PRODUCT_PUBLISHER}"

!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "Welcome to ${PRODUCT_NAME} v${PRODUCT_VERSION} Setup"
!define MUI_WELCOMEPAGE_TEXT "This installer sets up ${PRODUCT_NAME} on your Windows 10 or Windows 11 (64-bit) computer.$\r$\n$\r$\nImportant Notes:$\r$\n- Installs per-user into %LOCALAPPDATA%\Programs\HomeVault (no Administrator rights required for app files).$\r$\n- Upgrades and uninstalls never delete your dedicated vault storage directory or stored files.$\r$\n- HomeVault is a local storage service, not a redundant backup system."

!define MUI_FINISHPAGE_RUN "$INSTDIR\${PRODUCT_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "Launch ${PRODUCT_NAME} now"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "HomeVault requires a 64-bit (x64) installation of Windows 10 or Windows 11."
    Abort
  ${EndIf}

  ${IfNot} ${AtLeastWin10}
    MessageBox MB_ICONSTOP "HomeVault requires Windows 10 (64-bit) or Windows 11 (64-bit)."
    Abort
  ${EndIf}
FunctionEnd

Function CheckAndProvisionWebView2
  ; Check 64-bit and WOW6432Node machine keys and current-user key for Microsoft Edge WebView2 Runtime
  SetRegView 32
  ReadRegStr $0 HKLM "SOFTWARE\Microsoft\EdgeUpdate\Clients\${WEBVIEW2_CLIENT_GUID}" "pv"
  ${If} $0 == ""
    ReadRegStr $0 HKCU "Software\Microsoft\EdgeUpdate\Clients\${WEBVIEW2_CLIENT_GUID}" "pv"
  ${EndIf}
  ${If} $0 == ""
    SetRegView 64
    ReadRegStr $0 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\${WEBVIEW2_CLIENT_GUID}" "pv"
  ${EndIf}
  ${If} $0 == ""
    ReadRegStr $0 HKLM "SOFTWARE\Microsoft\EdgeUpdate\Clients\${WEBVIEW2_CLIENT_GUID}" "pv"
  ${EndIf}

  ${If} $0 != ""
    ${If} $0 != "0.0.0.0"
      DetailPrint "Detected Microsoft Edge WebView2 Runtime version $0."
      Return
    ${EndIf}
  ${EndIf}

  DetailPrint "Microsoft Edge WebView2 Runtime was not detected."

  ; 1. Check if the user placed the standalone offline WebView2 installer next to the Setup .exe
  IfFileExists "$EXEDIR\MicrosoftEdgeWebView2RuntimeInstallerX64.exe" 0 CheckOnlineBootstrapper
    MessageBox MB_OKCANCEL|MB_ICONINFORMATION "HomeVault requires the Microsoft Edge WebView2 Runtime to display its desktop window.$\r$\n$\r$\nAn offline WebView2 installer (MicrosoftEdgeWebView2RuntimeInstallerX64.exe) was found in the setup folder. Click OK to install it now." IDOK RunOfflineWV2
    Abort "Installation cancelled because WebView2 Runtime is required."
  RunOfflineWV2:
    DetailPrint "Running offline Microsoft Edge WebView2 Runtime installer..."
    ExecWait '"$EXEDIR\MicrosoftEdgeWebView2RuntimeInstallerX64.exe" /install' $1
    Return

  CheckOnlineBootstrapper:
    MessageBox MB_OKCANCEL|MB_ICONEXCLAMATION "Microsoft Edge WebView2 Runtime is required by HomeVault and was not found on this Windows 10/11 system.$\r$\n$\r$\n- For ONLINE setup: Click OK to open or download Microsoft's official WebView2 Runtime installer (requires internet access).$\r$\n- For OFFLINE setup: Click Cancel, place MicrosoftEdgeWebView2RuntimeInstallerX64.exe in the same folder as this installer, and run setup again." IDOK DownloadOnlineWV2
    Abort "Installation paused until Microsoft Edge WebView2 Runtime is installed."

  DownloadOnlineWV2:
    DetailPrint "Downloading official Microsoft Edge WebView2 Evergreen Bootstrapper..."
    ExecWait 'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Invoke-WebRequest -Uri \"https://go.microsoft.com/fwlink/p/?LinkId=2124703\" -OutFile \"$TEMP\MicrosoftEdgeWebview2Setup.exe\"; Start-Process -FilePath \"$TEMP\MicrosoftEdgeWebview2Setup.exe\" -Wait"' $2
FunctionEnd

Section "Install HomeVault" SecInstall
  SectionIn RO
  Call CheckAndProvisionWebView2

  SetOutPath "$INSTDIR"
  File "..\..\bin\${PRODUCT_EXE}"
  File "..\..\..\PLAN.md"
  File "..\..\..\DEPLOYMENT.md"

  WriteRegStr HKCU "Software\${PRODUCT_NAME}" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\${PRODUCT_NAME}" "Version" "${PRODUCT_VERSION}"

  WriteUninstaller "$INSTDIR\Uninstall-HomeVault.exe"

  ; Register in Windows Installed Apps (Add/Remove Programs) for current user
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "${PRODUCT_NAME}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "${PRODUCT_PUBLISHER}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\${PRODUCT_EXE}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\Uninstall-HomeVault.exe"'
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1

  ; Create Start Menu and Desktop shortcuts (no automatic startup-on-boot registration)
  CreateDirectory "$SMPROGRAMS\${PRODUCT_NAME}"
  CreateShortCut "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME}.lnk" "$INSTDIR\${PRODUCT_EXE}"
  CreateShortCut "$SMPROGRAMS\${PRODUCT_NAME}\Uninstall ${PRODUCT_NAME}.lnk" "$INSTDIR\Uninstall-HomeVault.exe"
  CreateShortCut "$DESKTOP\${PRODUCT_NAME}.lnk" "$INSTDIR\${PRODUCT_EXE}"

  DetailPrint "HomeVault v${PRODUCT_VERSION} installed to $INSTDIR."
  DetailPrint "Existing configuration (%LOCALAPPDATA%\HomeVault\config.json) and dedicated storage files are preserved."
SectionEnd

Section "Uninstall"
  ; Remove application binaries and shortcuts only.
  ; NEVER delete %LOCALAPPDATA%\HomeVault\config.json or the user's dedicated storage folder.
  Delete "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME}.lnk"
  Delete "$SMPROGRAMS\${PRODUCT_NAME}\Uninstall ${PRODUCT_NAME}.lnk"
  RMDir "$SMPROGRAMS\${PRODUCT_NAME}"
  Delete "$DESKTOP\${PRODUCT_NAME}.lnk"

  Delete "$INSTDIR\${PRODUCT_EXE}"
  Delete "$INSTDIR\PLAN.md"
  Delete "$INSTDIR\DEPLOYMENT.md"
  Delete "$INSTDIR\Uninstall-HomeVault.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKCU "${UNINSTALL_KEY}"
  DeleteRegKey HKCU "Software\${PRODUCT_NAME}"

  DetailPrint "Uninstalled HomeVault program files. Your dedicated storage folder and %LOCALAPPDATA%\HomeVault\config.json were preserved."
SectionEnd
