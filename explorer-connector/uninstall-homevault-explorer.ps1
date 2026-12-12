[CmdletBinding()]
param(
  [string]$RemoteHost = 'your-host.ts.net',
  [string]$ShareName = 'HomeVault',
  [switch]$KeepDriveMapping,
  [switch]$NoRefresh,
  [switch]$LoadHelpersOnly
)

$ErrorActionPreference = 'Stop'

$VaultClsid = '{7E4B9A2C-3F1D-4A8E-9C51-82D04A1F6B90}'

function Find-VaultMappedDrives {
  param(
    [string]$ExpectedUnc,
    [hashtable]$MockMappings = $null
  )

  $matched = New-Object 'System.Collections.Generic.List[string]'
  if ($null -ne $MockMappings) {
    foreach ($kv in $MockMappings.GetEnumerator()) {
      if ($kv.Value -ieq $ExpectedUnc) {
        $drv = "$($kv.Key.ToUpperInvariant().TrimEnd(':')):"
        if (-not $matched.Contains($drv)) { $matched.Add($drv) }
      }
    }
    return $matched.ToArray()
  }

  $smbMaps = Get-SmbMapping -ErrorAction SilentlyContinue
  foreach ($m in $smbMaps) {
    if ($m.RemotePath -ieq $ExpectedUnc -and $m.LocalPath -match '^([A-Za-z]:)') {
      $drv = $Matches[1].ToUpperInvariant()
      if (-not $matched.Contains($drv)) { $matched.Add($drv) }
    }
  }

  $netLines = & net.exe use 2>$null
  foreach ($line in $netLines) {
    if ($line -match '^\S*\s+([A-Za-z]:)\s+(\\\\[^\s]+)') {
      $drv = $Matches[1].ToUpperInvariant()
      $rem = $Matches[2].Trim()
      if ($rem -ieq $ExpectedUnc -and -not $matched.Contains($drv)) {
        $matched.Add($drv)
      }
    }
  }

  return $matched.ToArray()
}

if ($LoadHelpersOnly) {
  return
}

function Invoke-ShellRefresh {
  if ($NoRefresh) { return }
  $typeName = 'HomeVaultShellNotify'
  if (-not ([System.Management.Automation.PSTypeName]$typeName).Type) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class HomeVaultShellNotify {
  [DllImport("shell32.dll", CharSet = CharSet.Auto, SetLastError = true)]
  public static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);
}
"@ -ErrorAction SilentlyContinue | Out-Null
  }
  try {
    [HomeVaultShellNotify]::SHChangeNotify(0x08000000, 0x0000, [IntPtr]::Zero, [IntPtr]::Zero)
  } catch {
    # Non-fatal
  }
}

Write-Host '=== Home Vault Explorer Connector Uninstaller ===' -ForegroundColor Cyan

# 1. Remove HKCU CLSID, WOW6432Node CLSID, and Desktop NameSpace keys (idempotent)
$keysToRemove = @(
  "HKCU:\Software\Classes\CLSID\$VaultClsid",
  "HKCU:\Software\Classes\WOW6432Node\CLSID\$VaultClsid",
  "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace\$VaultClsid"
)

foreach ($regKey in $keysToRemove) {
  if (Test-Path -LiteralPath $regKey) {
    Remove-Item -LiteralPath $regKey -Recurse -Force
    Write-Host "Removed registry key: $regKey" -ForegroundColor Green
  }
}

# 2. Remove HideDesktopIcons value if present
$hideDesktopKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\HideDesktopIcons\NewStartPanel'
if (Test-Path -LiteralPath $hideDesktopKey) {
  $existingProp = Get-ItemProperty -LiteralPath $hideDesktopKey -Name $VaultClsid -ErrorAction SilentlyContinue
  if ($null -ne $existingProp) {
    Remove-ItemProperty -LiteralPath $hideDesktopKey -Name $VaultClsid -Force
    Write-Host "Removed HideDesktopIcons value for $VaultClsid" -ForegroundColor Green
  }
}

# 3. Detect and unmap any drive letter(s) mapped to \\your-host.ts.net\HomeVault
if (-not $KeepDriveMapping) {
  $expectedUnc = "\\$RemoteHost\$ShareName"
  $mappedDrives = Find-VaultMappedDrives -ExpectedUnc $expectedUnc
  foreach ($driveColon in $mappedDrives) {
    $null = & net.exe use $driveColon /delete /y 2>&1
    Write-Host "Unmapped $driveColon ($expectedUnc)" -ForegroundColor Green
  }
}

# 4. Delete %LOCALAPPDATA%\HomeVault\homevault.ico (and folder if empty)
$localIconDir = Join-Path $env:LOCALAPPDATA 'HomeVault'
$destIcon = Join-Path $localIconDir 'homevault.ico'
if (Test-Path -LiteralPath $destIcon) {
  Remove-Item -LiteralPath $destIcon -Force
  Write-Host "Removed icon file: $destIcon" -ForegroundColor Green
}
if (Test-Path -LiteralPath $localIconDir) {
  $remaining = Get-ChildItem -LiteralPath $localIconDir -Force -ErrorAction SilentlyContinue
  if (-not $remaining -or $remaining.Count -eq 0) {
    Remove-Item -LiteralPath $localIconDir -Force -ErrorAction SilentlyContinue
  }
}

# 5. Notify Explorer
Invoke-ShellRefresh

Write-Host 'Home Vault has been cleanly removed from Windows File Explorer.' -ForegroundColor Green
exit 0
