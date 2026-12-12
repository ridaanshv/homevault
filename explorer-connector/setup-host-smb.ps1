[CmdletBinding()]
param(
  [string]$ShareName = 'HomeVault',
  [string]$SharePath = 'C:\HomeVaultMount',
  [string]$InternalDataPath = 'C:\HomeVaultData',
  [string]$SmbUserName = 'HomeVaultSMB',
  [string]$TailscaleCidr = '100.64.0.0/10',
  [SecureString]$Password,
  [switch]$ResetPassword,
  [switch]$AllowRiskyTargets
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
$LocalAccount = "$env:COMPUTERNAME\$SmbUserName"
$RiskySubdirNames = @('WindowsApps', 'WpSystem', 'WUDownloadCache', '$WINDOWS.~TMP', 'SteamLibrary')

function Set-InteractiveLogonDenyRights {
  param([System.Security.Principal.SecurityIdentifier]$UserSid)

  $sidToken = "*$($UserSid.Value)"
  $tempInf = Join-Path $env:TEMP "hv-secpol-$PID.inf"
  $tempDb = Join-Path $env:TEMP "hv-secpol-$PID.sdb"
  try {
    $null = & secedit.exe /export /cfg $tempInf /areas USER_RIGHTS 2>&1
    if (-not (Test-Path -LiteralPath $tempInf)) { return }

    $lines = Get-Content -LiteralPath $tempInf -Encoding Unicode
    foreach ($rightName in @('SeDenyInteractiveLogonRight', 'SeDenyRemoteInteractiveLogonRight')) {
      $matched = $false
      for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match "^$rightName\s*=\s*(.*)$") {
          $matched = $true
          $existing = $Matches[1].Trim()
          $tokens = @($existing -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
          if ($tokens -notcontains $sidToken) {
            $tokens += $sidToken
            $lines[$i] = "$rightName = $($tokens -join ',')"
          }
        }
      }
      if (-not $matched) {
        $privIdx = [Array]::FindIndex($lines, [Predicate[string]]{ param($l) $l.Trim() -ieq '[Privilege Rights]' })
        if ($privIdx -ge 0) {
          $before = $lines[0..$privIdx]
          $after = if ($privIdx + 1 -lt $lines.Count) { $lines[($privIdx + 1)..($lines.Count - 1)] } else { @() }
          $lines = @($before + @("$rightName = $sidToken") + $after)
        }
      }
    }

    Set-Content -LiteralPath $tempInf -Value $lines -Encoding Unicode
    $null = & secedit.exe /configure /db $tempDb /cfg $tempInf /areas USER_RIGHTS 2>&1
  } finally {
    Remove-Item -LiteralPath $tempInf -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $tempDb -Force -ErrorAction SilentlyContinue
  }
}

Write-Host '=== Home Vault Hardened Tailscale-Only SMB Host Setup ===' -ForegroundColor Cyan

# 1. Pre-flight check on C:\HomeVaultMount junctions (drive roots & risky Windows/app folders)
Write-Host "[1/5] Auditing mount root '$SharePath' junctions..." -ForegroundColor Yellow
if (-not (Test-Path -LiteralPath $SharePath)) {
  New-Item -ItemType Directory -Path $SharePath -Force | Out-Null
}

$junctionTargets = @()
$mountEntries = Get-ChildItem -LiteralPath $SharePath -Force -ErrorAction SilentlyContinue
foreach ($entry in $mountEntries) {
  $isReparse = [bool]($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)
  if (-not $isReparse) { continue }

  $targetRaw = $entry.Target
  if ($targetRaw -is [Array]) { $targetRaw = $targetRaw[0] }
  if (-not $targetRaw) { continue }
  $resolvedTarget = [IO.Path]::GetFullPath([string]$targetRaw)

  if ($resolvedTarget -match '^[A-Za-z]:\\?$') {
    $msg = "[SECURITY GUARD] Junction '$($entry.Name)' points to drive root '$resolvedTarget'."
    if (-not $AllowRiskyTargets) {
      throw "$msg Sharing an entire drive root over SMB is blocked. Share specific subfolders instead (or pass -AllowRiskyTargets to override)."
    }
    Write-Warning $msg
  }

  if (Test-Path -LiteralPath $resolvedTarget) {
    $foundRisky = @()
    foreach ($riskName in $RiskySubdirNames) {
      $candidate = Join-Path $resolvedTarget $riskName
      if (Test-Path -LiteralPath $candidate) {
        $foundRisky += $riskName
      }
    }
    if ($foundRisky.Count -gt 0) {
      Write-Warning "[SECURITY WARNING] Share '$($entry.Name)' ($resolvedTarget) contains Windows/app/game directories: $($foundRisky -join ', '). Consider sharing specific subfolders instead of '$resolvedTarget'."
    }
    $junctionTargets += $resolvedTarget
  }
}
Write-Host "  Audited $($junctionTargets.Count) active share junction(s) in $SharePath." -ForegroundColor Green

# 2. Ensure dedicated least-privilege local user HomeVaultSMB exists (never Administrators, never interactive owner)
Write-Host "[2/5] Configuring dedicated least-privilege SMB account '$LocalAccount'..." -ForegroundColor Yellow
$smbUser = Get-LocalUser -Name $SmbUserName -ErrorAction SilentlyContinue
if (-not $smbUser) {
  $secPwd = $Password
  if (-not $secPwd) {
    $secPwd = Read-Host -Prompt "Create a strong password for dedicated SMB account '$SmbUserName'" -AsSecureString
  }
  if (-not $secPwd -or $secPwd.Length -eq 0) {
    throw "Password cannot be empty when creating '$SmbUserName'."
  }
  $smbUser = New-LocalUser `
    -Name $SmbUserName `
    -Password $secPwd `
    -FullName 'Home Vault SMB Access' `
    -Description 'Home Vault Tailscale SMB account' `
    -PasswordNeverExpires `
    -UserMayNotChangePassword
  Write-Host "  Created local user '$LocalAccount'." -ForegroundColor Green
} else {
  if ($ResetPassword -or $Password) {
    $secPwd = $Password
    if (-not $secPwd) {
      $secPwd = Read-Host -Prompt "Enter new password for '$SmbUserName'" -AsSecureString
    }
    if (-not $secPwd -or $secPwd.Length -eq 0) {
      throw "Password cannot be empty when resetting '$SmbUserName'."
    }
    Set-LocalUser -Name $SmbUserName -Password $secPwd -PasswordNeverExpires $true
    Write-Host "  Updated password for '$LocalAccount'." -ForegroundColor Green
  }
  if (-not $smbUser.Enabled) {
    Enable-LocalUser -Name $SmbUserName
  }
  Set-LocalUser -Name $SmbUserName -PasswordNeverExpires $true
  Write-Host "  Verified existing local user '$LocalAccount'." -ForegroundColor Green
}

# Ensure HomeVaultSMB is strictly excluded from privileged/interactive groups
foreach ($privGroup in @('Administrators', 'Remote Desktop Users', 'Backup Operators', 'Power Users')) {
  try {
    Remove-LocalGroupMember -Group $privGroup -Member $SmbUserName -ErrorAction SilentlyContinue
  } catch {}
}
# Ensure standard Users membership for SeNetworkLogonRight
try {
  Add-LocalGroupMember -Group 'Users' -Member $SmbUserName -ErrorAction SilentlyContinue
} catch {}

# Hide from Windows Welcome screen and deny local/RDP interactive logon
$specialListKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
if (-not (Test-Path -LiteralPath $specialListKey)) {
  New-Item -Path $specialListKey -Force | Out-Null
}
Set-ItemProperty -LiteralPath $specialListKey -Name $SmbUserName -Value 0 -Type DWord -Force
Set-InteractiveLogonDenyRights -UserSid $smbUser.SID
Write-Host "  Hardened '$LocalAccount' (non-admin, hidden from sign-in screen, interactive/RDP logon denied)." -ForegroundColor Green

# 3. Configure explicit NTFS permissions: allow mount + junction targets, explicitly DENY internal data & project root
Write-Host '[3/5] Applying least-privilege NTFS ACLs...' -ForegroundColor Yellow
# Read & traverse on C:\HomeVaultMount (cannot delete or repoint junctions themselves)
$null = & icacls.exe $SharePath /grant "${LocalAccount}:(OI)(CI)(RX)" 2>&1
if ($LASTEXITCODE -ne 0) {
  throw "Failed to apply NTFS read/execute ACL on $SharePath"
}

# Modify access on each non-root share target folder (root header inheritance only, fast & non-recursive)
foreach ($targetDir in ($junctionTargets | Select-Object -Unique)) {
  if ($targetDir -match '^[A-Za-z]:\\?$') { continue }
  $null = & icacls.exe $targetDir /grant "${LocalAccount}:(OI)(CI)(M)" 2>&1
  if ($LASTEXITCODE -ne 0) {
    Write-Warning "Could not update NTFS ACL on target '$targetDir' (exit $LASTEXITCODE)."
  } else {
    Write-Host "  Granted NTFS Modify to '$LocalAccount' on share target: $targetDir" -ForegroundColor Green
  }
}

# Explicit NTFS DENY on C:\HomeVaultData and application source folder (.env protection)
foreach ($protectedDir in @($InternalDataPath, $ProjectRoot)) {
  if ($protectedDir -and (Test-Path -LiteralPath $protectedDir)) {
    $null = & icacls.exe $protectedDir /deny "${LocalAccount}:(OI)(CI)(F)" 2>&1
    Write-Host "  Applied explicit NTFS DENY for '$LocalAccount' on: $protectedDir" -ForegroundColor Green
  }
}

# 4. Ensure LanmanServer is running & lock Windows Firewall TCP 445 strictly to Tailscale (100.64.0.0/10)
Write-Host '[4/5] Hardening LanmanServer and Windows Firewall TCP 445 rules...' -ForegroundColor Yellow
Set-Service -Name 'LanmanServer' -StartupType Automatic
$svc = Get-Service -Name 'LanmanServer'
if ($svc.Status -ne 'Running') {
  Start-Service -Name 'LanmanServer'
}

# Disable built-in Windows SMB-In allow rules so LAN / public Wi-Fi peers cannot piggyback on additive allow rules
$builtinSmbRules = Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
  $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' -and (
    $_.DisplayName -like 'File and Printer Sharing*SMB-In*' -or
    $_.Name -like 'FPS-SMB-In-*'
  )
}
foreach ($r in $builtinSmbRules) {
  if ($r.Enabled -eq 'True' -or $r.Enabled -eq $true) {
    Disable-NetFirewallRule -Name $r.Name | Out-Null
    Write-Host "  Disabled built-in allow rule: $($r.DisplayName) ($($r.Name))" -ForegroundColor Green
  }
}

# Explicit Tailscale-only Allow rule (100.64.0.0/10)
$allowRuleName = 'HomeVault SMB (Tailscale Only)'
$existingAllow = Get-NetFirewallRule -DisplayName $allowRuleName -ErrorAction SilentlyContinue
if ($existingAllow) {
  Remove-NetFirewallRule -DisplayName $allowRuleName -Confirm:$false
}
New-NetFirewallRule `
  -DisplayName $allowRuleName `
  -Description "Allow inbound SMB (TCP 445) for Home Vault strictly from Tailscale ($TailscaleCidr)." `
  -Direction Inbound `
  -Action Allow `
  -Protocol TCP `
  -LocalPort 445 `
  -RemoteAddress $TailscaleCidr `
  -Profile Any `
  -Enabled True | Out-Null

# Explicit Non-Tailscale Block rules (IPv4 outside 100.64.0.0/10 + all IPv6) so re-enabled default rules still cannot expose TCP 445
$blockV4RuleName = 'HomeVault SMB (Block Non-Tailscale IPv4)'
$existingBlockV4 = Get-NetFirewallRule -DisplayName $blockV4RuleName -ErrorAction SilentlyContinue
if ($existingBlockV4) {
  Remove-NetFirewallRule -DisplayName $blockV4RuleName -Confirm:$false
}
New-NetFirewallRule `
  -DisplayName $blockV4RuleName `
  -Description 'Block inbound SMB (TCP 445) from all IPv4 addresses outside Tailscale 100.64.0.0/10.' `
  -Direction Inbound `
  -Action Block `
  -Protocol TCP `
  -LocalPort 445 `
  -RemoteAddress @('0.0.0.0-100.63.255.255', '100.128.0.0-255.255.255.255') `
  -Profile Any `
  -Enabled True | Out-Null

$blockV6RuleName = 'HomeVault SMB (Block Non-Tailscale IPv6)'
$existingBlockV6 = Get-NetFirewallRule -DisplayName $blockV6RuleName -ErrorAction SilentlyContinue
if ($existingBlockV6) {
  Remove-NetFirewallRule -DisplayName $blockV6RuleName -Confirm:$false
}
New-NetFirewallRule `
  -DisplayName $blockV6RuleName `
  -Description 'Block inbound SMB (TCP 445) over non-Tailscale IPv6 (preserving Tailscale ULA fd7a:115c:a1e0::/48).' `
  -Direction Inbound `
  -Action Block `
  -Protocol TCP `
  -LocalPort 445 `
  -RemoteAddress @('fe80::/10', '2000::/3', 'fc00::/9', 'fd80::/9') `
  -Profile Any `
  -Enabled True | Out-Null

Write-Host "  Active Tailscale Allow ($TailscaleCidr) + Non-Tailscale Block rules configured on TCP 445." -ForegroundColor Green

# 5. Create or update SMB3-encrypted share HomeVault -> C:\HomeVaultMount restricted ONLY to HomeVaultSMB
Write-Host "[5/5] Configuring SMB3-encrypted share '$ShareName' -> '$SharePath' for '$LocalAccount'..." -ForegroundColor Yellow
$existingShare = Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue
if ($existingShare -and ($existingShare.Path -ine $SharePath)) {
  if ($existingShare.Path -ieq $InternalDataPath) {
    Write-Host "  Migrating existing SMB share '$ShareName' from $InternalDataPath to $SharePath..." -ForegroundColor Yellow
    Remove-SmbShare -Name $ShareName -Force
    $existingShare = $null
  } else {
    throw "SMB share '$ShareName' already exists pointing to '$($existingShare.Path)' instead of '$SharePath'."
  }
}

if (-not $existingShare) {
  New-SmbShare `
    -Name $ShareName `
    -Path $SharePath `
    -Description 'Home Vault Private Tailscale SMB3 Share' `
    -FullAccess $LocalAccount `
    -EncryptData $true | Out-Null
  Write-Host "  Created SMB3-encrypted share '$ShareName' -> '$SharePath'." -ForegroundColor Green
} else {
  Set-SmbShare -Name $ShareName -EncryptData $true -Force | Out-Null
  Grant-SmbShareAccess -Name $ShareName -AccountName $LocalAccount -AccessRight Full -Force | Out-Null
}

# Remove broad or interactive owner accounts from SMB share permissions so ONLY HomeVaultSMB has SMB access
$currentShareAcl = Get-SmbShareAccess -Name $ShareName -ErrorAction SilentlyContinue
foreach ($ace in $currentShareAcl) {
  if ($ace.AccountName -ine $LocalAccount -and $ace.AccountName -notmatch "\\$SmbUserName$") {
    Revoke-SmbShareAccess -Name $ShareName -AccountName $ace.AccountName -Force -ErrorAction SilentlyContinue | Out-Null
    Write-Host "  Revoked SMB share access for non-dedicated principal: $($ace.AccountName)" -ForegroundColor Green
  }
}

Write-Host ''
Write-Host '=== Verification Summary ===' -ForegroundColor Cyan
Write-Host '1. SMB Share Configuration:' -ForegroundColor Yellow
Get-SmbShare -Name $ShareName | Select-Object Name, Path, EncryptData | Format-Table -AutoSize
Write-Host '2. SMB Share Access Control List:' -ForegroundColor Yellow
Get-SmbShareAccess -Name $ShareName | Select-Object Name, AccountName, AccessControlType, AccessRight | Format-Table -AutoSize
Write-Host '3. Active Inbound TCP 445 Firewall Rules:' -ForegroundColor Yellow
Get-NetFirewallPortFilter -Protocol TCP | Where-Object { $_.LocalPort -eq '445' } | ForEach-Object {
  $rule = Get-NetFirewallRule -AssociatedNetFirewallPortFilter $_ -ErrorAction SilentlyContinue
  if ($rule -and $rule.Direction -eq 'Inbound' -and ($rule.Enabled -eq 'True' -or $rule.Enabled -eq $true)) {
    $addr = ($rule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue).RemoteAddress
    [PSCustomObject]@{
      DisplayName   = $rule.DisplayName
      Action        = $rule.Action
      Enabled       = $rule.Enabled
      RemoteAddress = ($addr -join ', ')
    }
  }
} | Format-Table -AutoSize

Write-Host "Remote Tailscale PCs should sign in with username: $LocalAccount" -ForegroundColor Cyan
