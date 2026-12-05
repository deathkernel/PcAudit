@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_audit.ps1"
set "RC=%ERRORLEVEL%"
echo.
if not "%RC%"=="0" echo Audit ended with an error. Review the message above.
pause
exit /b %RC%
