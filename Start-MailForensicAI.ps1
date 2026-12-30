param(
  [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"

$projectRoot = $PSScriptRoot
$backendRoot = Join-Path $projectRoot "backend"
$envFile = Join-Path $backendRoot ".env"
$envExample = Join-Path $backendRoot ".env.example"
$adminData = Join-Path $backendRoot "data\admin.json"
$logsDirectory = Join-Path $backendRoot "logs"
$pidFile = Join-Path $backendRoot "server.pid"

if (-not (Get-Command node.exe -ErrorAction SilentlyContinue)) {
  Write-Error "Node.js is required. Install Node.js 18 or newer, then run this launcher again."
  exit 1
}

if (-not (Test-Path -LiteralPath $envFile)) {
  Copy-Item -LiteralPath $envExample -Destination $envFile
  Write-Host "Created backend\.env from the example."
  Write-Host "Edit backend\.env and replace ADMIN_EMAIL and ADMIN_INITIAL_PASSWORD."
  Write-Host "Configure SMTP settings too if you want email password recovery."
  Start-Process notepad.exe -ArgumentList "`"$envFile`""
  exit 1
}

$settings = @{}
foreach ($line in Get-Content -LiteralPath $envFile) {
  if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$') {
    $value = $Matches[2].Trim()
    if ($value.Length -ge 2 -and
      (($value.StartsWith('"') -and $value.EndsWith('"')) -or
        ($value.StartsWith("'") -and $value.EndsWith("'")))) {
      $value = $value.Substring(1, $value.Length - 2)
    }
    $settings[$Matches[1]] = $value
  }
}

if ([string]::IsNullOrWhiteSpace($settings["ADMIN_USERNAME"]) -or
  [string]::IsNullOrWhiteSpace($settings["ADMIN_EMAIL"]) -or
  [string]::IsNullOrWhiteSpace($settings["ADMIN_INITIAL_PASSWORD"])) {
  Write-Error "Set ADMIN_USERNAME, ADMIN_EMAIL, and ADMIN_INITIAL_PASSWORD in backend\.env. Configure SMTP separately if password-reset email is needed."
  Start-Process notepad.exe -ArgumentList "`"$envFile`""
  exit 1
}

$port = 3000
if ($settings.ContainsKey("PORT") -and $settings["PORT"] -match '^\d+$') {
  $port = [int]$settings["PORT"]
}
$hostName = "127.0.0.1"
if (-not [string]::IsNullOrWhiteSpace($settings["HOST"])) {
  $hostName = $settings["HOST"]
}
$connectHost = $hostName
if ($connectHost -eq "0.0.0.0" -or $connectHost -eq "::") {
  $connectHost = "127.0.0.1"
}
$baseUrl = "http://{0}:{1}" -f $connectHost, $port
$healthUrl = "$baseUrl/api/health"

try {
  $health = Invoke-WebRequest -UseBasicParsing -Uri $healthUrl -TimeoutSec 1
  if ($health.StatusCode -eq 200) {
    if (-not $NoBrowser) {
      Start-Process "$baseUrl/html/login.html"
    }
    Write-Host "MailForensic AI is already running. Opened $baseUrl/html/login.html"
    exit 0
  }
} catch {
  # No responding MailForensic backend yet; start one below.
}

$nodeModules = Join-Path $backendRoot "node_modules\nodemailer"
if (-not (Test-Path -LiteralPath $nodeModules)) {
  Write-Error "Backend dependencies are missing. Run 'npm.cmd ci' in the backend folder, then retry."
  exit 1
}

New-Item -ItemType Directory -Force -Path $logsDirectory | Out-Null
$stdoutLog = Join-Path $logsDirectory "server.stdout.log"
$stderrLog = Join-Path $logsDirectory "server.stderr.log"
$nodePath = (Get-Command node.exe).Source
$serverScript = Join-Path $backendRoot "server.js"
$process = Start-Process -FilePath $nodePath `
  -ArgumentList "`"$serverScript`"" `
  -WorkingDirectory $backendRoot `
  -WindowStyle Hidden `
  -RedirectStandardOutput $stdoutLog `
  -RedirectStandardError $stderrLog `
  -PassThru

Set-Content -LiteralPath $pidFile -Value $process.Id -NoNewline
$ready = $false
for ($attempt = 0; $attempt -lt 40; $attempt++) {
  Start-Sleep -Milliseconds 500
  try {
    $health = Invoke-WebRequest -UseBasicParsing -Uri $healthUrl -TimeoutSec 1
    if ($health.StatusCode -eq 200) {
      $ready = $true
      break
    }
  } catch {
    if ($process.HasExited) { break }
  }
}

if (-not $ready) {
  if (-not $process.HasExited) {
    Stop-Process -Id $process.Id
  }
  Remove-Item -LiteralPath $pidFile -Force -ErrorAction SilentlyContinue
  $errorDetail = ""
  if (Test-Path -LiteralPath $stderrLog) {
    $errorDetail = (Get-Content -LiteralPath $stderrLog -Tail 8) -join "`n"
  }
  if ([string]::IsNullOrWhiteSpace($errorDetail)) {
    $errorDetail = "Check backend\.env and backend\logs\server.stderr.log."
  }
  Write-Error "MailForensic AI backend did not become ready.`n$errorDetail"
  exit 1
}

if (-not $NoBrowser) {
  Start-Process "$baseUrl/html/login.html"
  Write-Host "The login page has opened in your browser."
}
Write-Host "MailForensic AI backend is running at $baseUrl"
Write-Host "To stop the backend, run Stop-MailForensicAI.ps1."
