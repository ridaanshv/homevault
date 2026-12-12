# Home Vault - Native Windows Explorer Folder Picker
# Opens the modern Windows Explorer dialog on the Windows host and prints the selected path to stdout.

$ErrorActionPreference = "Stop"

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $scriptDir) { $scriptDir = (Get-Location).Path }
$csPath = Join-Path $scriptDir "FolderPicker.cs"

$selected = $null

# 1. Try modern COM IFileOpenDialog
if (Test-Path -LiteralPath $csPath) {
    try {
        if (-not ([System.Management.Automation.PSTypeName]'HomeVault.FolderPicker').Type) {
            Add-Type -Path $csPath -ReferencedAssemblies System.Windows.Forms
        }
        $selected = [HomeVault.FolderPicker]::ShowDialog()
    } catch {
        $selected = $null
    }
}

# 2. Fallback to OpenFileDialog if IFileOpenDialog fails or returns null
if (-not $selected) {
    try {
        Add-Type -AssemblyName System.Windows.Forms
        $dialog = New-Object System.Windows.Forms.OpenFileDialog
        $dialog.ValidateNames = $false
        $dialog.CheckFileExists = $false
        $dialog.CheckPathExists = $true
        $dialog.FileName = "Select Folder"
        $dialog.Title = "Open"
        if (Test-Path -LiteralPath "D:\") {
            $dialog.InitialDirectory = "D:\"
        }
        $topForm = New-Object System.Windows.Forms.Form
        $topForm.TopMost = $true
        $topForm.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
        $res = $dialog.ShowDialog($topForm)
        $topForm.Dispose()
        if ($res -eq [System.Windows.Forms.DialogResult]::OK -and $dialog.FileName) {
            $p = $dialog.FileName
            if (Test-Path -LiteralPath $p -PathType Container) {
                $selected = $p
            } else {
                $selected = Split-Path -Parent $p
            }
        }
    } catch {}
}

if ($selected) {
    Write-Output $selected
}
