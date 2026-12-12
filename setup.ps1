# Home Vault - First-Run Setup Launcher
[CmdletBinding()]
param (
    [string]$Role,
    [string]$ServerUrl
)

$script = Join-Path $PSScriptRoot "setup-wizard.ps1"
& $script -Role $Role -ServerUrl $ServerUrl
