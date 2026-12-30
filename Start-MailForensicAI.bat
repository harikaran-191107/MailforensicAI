@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-MailForensicAI.ps1"
if errorlevel 1 (
  echo.
  pause
)
