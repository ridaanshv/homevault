@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall-homevault-explorer.ps1" %*
set "EXIT_CODE=%ERRORLEVEL%"
echo.
if not "%EXIT_CODE%"=="0" (
  echo Uninstallation failed with exit code %EXIT_CODE%.
) else (
  echo Uninstallation completed successfully.
)
if /i not "%~1"=="--nopause" pause
exit /b %EXIT_CODE%
