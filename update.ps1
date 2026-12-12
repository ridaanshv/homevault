$ErrorActionPreference = "Stop"

$TaskName = "HomeVault"
$ProjectDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
Set-Location $ProjectDir

Write-Host "Stopping Scheduled Task '$TaskName'..."
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $TaskName
}

Write-Host "Updating production dependencies..."
npm install --omit=dev --no-audit --no-fund

Write-Host "Restarting Scheduled Task '$TaskName'..."
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Start-ScheduledTask -TaskName $TaskName
    Write-Host "Home Vault restarted." -ForegroundColor Green
} else {
    Write-Warning "Scheduled Task '$TaskName' is not installed yet. Run .\install-windows.ps1 as Administrator first."
}
