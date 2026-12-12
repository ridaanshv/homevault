#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

$TaskName = "HomeVault"
$ProjectDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Definition }
if (-not $ProjectDir) { $ProjectDir = (Get-Location).Path }
$NodePath = (Get-Command node.exe -ErrorAction Stop).Source
$ServerScript = Join-Path $ProjectDir "server.js"
$EnvFile = Join-Path $ProjectDir ".env"

if (-not (Test-Path $EnvFile)) {
    Write-Error "Missing .env file in $ProjectDir. Run 'npm run set-password' and configure STORAGE_ROOTS before installing."
    exit 1
}

Write-Host "Configuring Windows power policy for always-on AC operation..."
# Disable sleep and hibernate on AC power
powercfg /change standby-timeout-ac 0
powercfg /change hibernate-timeout-ac 0
# Set lid close action on AC power to Do Nothing (SUB_BUTTONS = 4f971e89-eebd-4455-a8de-9e59040e7347, LIDACTION = 5ca83367-6e45-459f-a27b-476b1d01c936, 0 = Do Nothing)
powercfg /setacvalueindex SCHEME_CURRENT 4f971e89-eebd-4455-a8de-9e59040e7347 5ca83367-6e45-459f-a27b-476b1d01c936 0
powercfg /setactive SCHEME_CURRENT

Write-Host "Registering Scheduled Task '$TaskName' (S4U boot start, auto-restart on failure)..."
$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

$Action = New-ScheduledTaskAction -Execute $NodePath -Argument "`"$ServerScript`"" -WorkingDirectory $ProjectDir
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Principal = New-ScheduledTaskPrincipal -UserId $CurrentUser -LogonType S4U -RunLevel Limited
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -StartWhenAvailable `
    -MultipleInstances IgnoreNew

if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger $Trigger `
    -Principal $Principal `
    -Settings $Settings `
    -Description "Home Vault personal file transfer server on 127.0.0.1" | Out-Null

Start-ScheduledTask -TaskName $TaskName
Write-Host "Task '$TaskName' started. Waiting briefly for health check..."
Start-Sleep -Seconds 2

try {
    $Resp = Invoke-RestMethod -Uri "http://127.0.0.1:3000/health" -TimeoutSec 5
    if ($Resp -eq "ok") {
        Write-Host "Home Vault is running and healthy at http://127.0.0.1:3000/health" -ForegroundColor Green
    }
} catch {
    Write-Warning "Health check on port 3000 did not respond yet. Check your PORT setting in .env or logs in DATA_DIR."
}
