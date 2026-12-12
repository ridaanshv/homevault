[CmdletBinding()]
param(
  [string]$TaskName = 'HomeVault'
)

$ErrorActionPreference = 'Stop'

# Verify Administrator privileges
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Error 'This script must be run from an elevated (Administrator) PowerShell window.'
  Write-Host 'Run this command in an Administrator PowerShell window:' -ForegroundColor Yellow
  Write-Host "  powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`"" -ForegroundColor Cyan
  exit 1
}

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$WrapperPath = Join-Path $PSScriptRoot 'run-service.ps1'
$EnvFile = Join-Path $ProjectRoot '.env'

if (-not (Test-Path -LiteralPath $WrapperPath)) {
  throw "Service wrapper script not found at: $WrapperPath"
}

$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if (-not $task) {
  throw "Scheduled task '$TaskName' was not found. Run install/setup first."
}

$healthPort = 3000
if (Test-Path -LiteralPath $EnvFile) {
  foreach ($line in (Get-Content -LiteralPath $EnvFile)) {
    if ($line -match '^\s*PORT\s*=\s*(\d+)\s*$') {
      $healthPort = [int]$Matches[1]
      break
    }
  }
}

$expectedArgs = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$WrapperPath`""
$currentAction = $task.Actions | Select-Object -First 1
$alreadyAttached = (
  $currentAction -and
  ($currentAction.Execute -match 'powershell(\.exe)?$') -and
  ($currentAction.Arguments -eq $expectedArgs)
)

Write-Host "=== Attaching HomeVault Service Wrapper ($TaskName) ===" -ForegroundColor Cyan

if ($alreadyAttached) {
  Write-Host "Scheduled task '$TaskName' is already configured to launch via run-service.ps1." -ForegroundColor Green
  if ($task.State -ne 'Running') {
    Start-ScheduledTask -TaskName $TaskName
  }
} else {
  if ($task.State -eq 'Running') {
    Write-Host "Stopping running scheduled task '$TaskName'..." -ForegroundColor Yellow
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
  }

  $newAction = New-ScheduledTaskAction `
    -Execute 'powershell.exe' `
    -Argument $expectedArgs `
    -WorkingDirectory $ProjectRoot

  Set-ScheduledTask -TaskName $TaskName -Action $newAction | Out-Null
  Write-Host "Updated '$TaskName' action to launch via run-service.ps1." -ForegroundColor Green

  Start-ScheduledTask -TaskName $TaskName
  Write-Host "Started '$TaskName'." -ForegroundColor Green
}

# Verify health endpoint responds 200 OK
$healthUrl = "http://127.0.0.1:$healthPort/health"
$healthy = $false
for ($i = 0; $i -lt 20; $i++) {
  Start-Sleep -Seconds 1
  try {
    $resp = Invoke-WebRequest -UseBasicParsing -Uri $healthUrl -TimeoutSec 3 -ErrorAction Stop
    if ($resp.StatusCode -eq 200) {
      $healthy = $true
      break
    }
  } catch {}
}

$updatedTask = Get-ScheduledTask -TaskName $TaskName
$act = $updatedTask.Actions | Select-Object -First 1

Write-Host ''
Write-Host '=== Updated Scheduled Task Action ===' -ForegroundColor Cyan
[PSCustomObject]@{
  TaskName         = $updatedTask.TaskName
  State            = $updatedTask.State
  Execute          = $act.Execute
  Arguments        = $act.Arguments
  WorkingDirectory = $act.WorkingDirectory
  HealthEndpoint   = if ($healthy) { "200 OK ($healthUrl)" } else { "Pending ($healthUrl)" }
} | Format-List

if (-not $healthy) {
  Write-Warning "Health check at $healthUrl did not respond within 20s; check C:\HomeVaultData\logs\service-err.log."
}
