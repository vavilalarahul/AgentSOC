@echo off
setlocal
cd /d "%~dp0"

echo.
echo ============================================================
echo AgentSOC Windows Live Demo
echo ============================================================
echo.
echo This launcher requests Administrator permission only so the
echo application can read the Windows Security Event Log.
echo WINDOWS LIVE RESPONSE EXECUTION IS DISABLED.
echo Recommendations are displayed only; Windows is never modified.
echo.

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0START_AGENTSOC_WINDOWS.ps1"

endlocal
