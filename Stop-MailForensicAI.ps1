$ErrorActionPreference = "Stop"

$backendRoot = Join-Path $PSScriptRoot "backend"
$pidFile = Join-Path $backendRoot "server.pid"
if (-not (Test-Path -LiteralPath $pidFile)) {
  Write-Host "No launcher-managed backend is running."
  exit 0
}

$serverPid = 0
if (-not [int]::TryParse((Get-Content -LiteralPath $pidFile -Raw).Trim(), [ref]$serverPid)) {
  Write-Error "The backend PID file is invalid. Inspect backend\server.pid before removing it."
  exit 1
}

$processInfo = Get-CimInstance Win32_Process -Filter "ProcessId = $serverPid"
$expectedScript = Join-Path $backendRoot "server.js"
if (-not $processInfo -or
  $processInfo.Name -ne "node.exe" -or
  $processInfo.CommandLine -notlike "*$expectedScript*") {
  Remove-Item -LiteralPath $pidFile -Force
  Write-Host "The launcher-managed backend is not running."
  exit 0
}

Stop-Process -Id $serverPid
Remove-Item -LiteralPath $pidFile -Force
Write-Host "MailForensic AI backend stopped."
