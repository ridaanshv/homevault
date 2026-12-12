@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-homevault-explorer.ps1" %*
set "EXIT_CODE=%ERRORLEVEL%"
echo.
if not "%EXIT_CODE%"=="0" (
  echo Installation failed with exit code %EXIT_CODE%.
) else (
  echo Installation completed successfully.
)
if /i not "%~1"=="--nopause" pause
exit /b %EXIT_CODE%
