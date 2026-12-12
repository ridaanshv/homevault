# Home Vault - Shared Folder Management (manage-shares.ps1)
# Manages in-place shared folders in .env without copying or moving any files.

[CmdletBinding()]
param (
    [switch]$List,
    [switch]$Add,
    [string]$Name,
    [string]$Path,
    [switch]$Remove,
    [string]$EnvFile,
    [switch]$NoRestart
)

$ErrorActionPreference = "Stop"

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $scriptDir) { $scriptDir = (Get-Location).Path }
if (-not $EnvFile) {
    $EnvFile = Join-Path $scriptDir ".env"
}

function Normalize-PathComparison([string]$p) {
    if (-not $p) { return "" }
    $resolved = [System.IO.Path]::GetFullPath($p).TrimEnd('\', '/')
    return $resolved.ToLowerInvariant()
}

function Test-IsDriveRoot([string]$p) {
    if (-not $p) { return $false }
    $resolved = [System.IO.Path]::GetFullPath($p)
    $root = [System.IO.Path]::GetPathRoot($resolved)
    return ($resolved.TrimEnd('\', '/').ToLowerInvariant() -eq $root.TrimEnd('\', '/').ToLowerInvariant())
}

function Test-IsSubpathOrSame([string]$parentDir, [string]$candidateDir) {
    $parentNorm = Normalize-PathComparison $parentDir
    $candidateNorm = Normalize-PathComparison $candidateDir
    if (-not $parentNorm -or -not $candidateNorm) { return $false }
    if ($parentNorm -eq $candidateNorm) { return $true }
    $prefix = $parentNorm + "\"
    return $candidateNorm.StartsWith($prefix)
}

function Get-ForbiddenSystemPaths() {
    $forbiddenExact = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $userProfile = $env:USERPROFILE
    if ($userProfile) {
        $null = $forbiddenExact.Add((Normalize-PathComparison $userProfile))
        $parentUsers = [System.IO.Path]::GetDirectoryName($userProfile)
        if ($parentUsers) {
            $null = $forbiddenExact.Add((Normalize-PathComparison $parentUsers))
        }
    }
    $null = $forbiddenExact.Add("c:\users")

    $systemTrees = [System.Collections.Generic.List[string]]::new()
    $candidates = @(
        $env:WINDIR,
        $env:SystemRoot,
        $env:ProgramFiles,
        $env:ProgramFilesX86,
        $env:ProgramW6432,
        $env:ProgramData,
        "C:\Windows",
        "C:\Program Files",
        "C:\Program Files (x86)",
        "C:\ProgramData",
        $PSScriptRoot,
        $scriptDir
    )

    foreach ($c in $candidates) {
        if ($c -and (Test-Path -LiteralPath $c)) {
            $systemTrees.Add([System.IO.Path]::GetFullPath($c))
        }
    }

    return @{
        ExactUserProfiles = $forbiddenExact
        SystemTrees = $systemTrees
    }
}

function Get-EnvDataDir([string]$filePath) {
    if (-not $filePath -or -not (Test-Path -LiteralPath $filePath)) {
        return $null
    }
    $lines = Get-Content -LiteralPath $filePath
    foreach ($line in $lines) {
        $trimmed = $line.Trim()
        if ($trimmed.StartsWith("DATA_DIR=")) {
            $val = $trimmed.Substring("DATA_DIR=".Length).Trim()
            if ($val) {
                return [System.IO.Path]::GetFullPath($val)
            }
        }
    }
    return $null
}

function Resolve-CanonicalPath([string]$fullPath) {
    $current = $fullPath
    $hasReparse = $false
    while ($current -and -not (Test-IsDriveRoot $current)) {
        try {
            $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                $hasReparse = $true
                break
            }
        } catch {
            break
        }
        $parent = [System.IO.Path]::GetDirectoryName($current)
        if ($parent -eq $current) { break }
        $current = $parent
    }
    if ($hasReparse) {
        $nodeOut = & node -e "process.stdout.write(require('fs').realpathSync.native(process.argv[1]))" -- $fullPath 2>$null
        if ($LASTEXITCODE -eq 0 -and $nodeOut) {
            return [System.IO.Path]::GetFullPath($nodeOut)
        }
    }
    return $fullPath
}

function Assert-PolicyForPath([string]$checkPath, [string]$envPath) {
    if (Test-IsDriveRoot $checkPath) {
        throw "Target '$checkPath' is a drive root (e.g. C:\ or D:\). Sharing entire drive roots is prohibited. Select a subfolder instead."
    }

    $forbidden = Get-ForbiddenSystemPaths
    $normTarget = Normalize-PathComparison $checkPath

    if ($forbidden.ExactUserProfiles.Contains($normTarget)) {
        throw "Target '$checkPath' is a user profile folder (e.g. C:\Users\<username> or C:\Users). Refusing to share. Please select a dedicated data folder."
    }

    if ($normTarget.StartsWith("c:\users\") -and $env:USERPROFILE) {
        $profNorm = Normalize-PathComparison $env:USERPROFILE
        if ($normTarget -ne $profNorm -and -not $normTarget.StartsWith($profNorm + "\")) {
            throw "Target '$checkPath' is inside another user profile. Refusing to share."
        }
    }

    foreach ($sysTree in $forbidden.SystemTrees) {
        if ((Test-IsSubpathOrSame $sysTree $checkPath) -or (Test-IsSubpathOrSame $checkPath $sysTree)) {
            throw "Target '$checkPath' overlaps with protected system or app directory '$sysTree'. Refusing to share."
        }
    }

    $targetEnv = if ($envPath) { $envPath } else { Join-Path $scriptDir ".env" }
    $dataDir = Get-EnvDataDir $targetEnv
    if ($dataDir) {
        if ((Test-IsSubpathOrSame $dataDir $checkPath) -or (Test-IsSubpathOrSame $checkPath $dataDir)) {
            throw "Target '$checkPath' overlaps with Home Vault DATA_DIR '$dataDir' (or is a parent or subfolder of it). Refusing to share."
        }
    }
}

function Validate-ShareTarget([string]$shareName, [string]$targetPath, [string]$envPath = $null) {
    if ([string]::IsNullOrWhiteSpace($shareName)) {
        throw "Share display name cannot be empty."
    }
    $trimmedName = $shareName.Trim()
    if ($trimmedName.Length -gt 40 -or $trimmedName -notmatch '^[a-zA-Z0-9 _-]+$') {
        throw "Invalid share name '$shareName'. Use letters, numbers, spaces, hyphens, or underscores only (max 40 characters)."
    }

    if ([string]::IsNullOrWhiteSpace($targetPath)) {
        throw "Folder path cannot be empty."
    }
    if ($targetPath.Contains([char]0)) {
        throw "Folder path contains an invalid null byte."
    }
    if ($targetPath -match '[. ]$') {
        throw "Folder path cannot end with a trailing dot or space."
    }

    $trimmedPath = $targetPath.Trim()
    if ($trimmedPath -match '^(\\\\|//)') {
        throw "UNC network paths are not allowed."
    }
    if ($trimmedPath -notmatch '^[a-zA-Z]:[\\/]') {
        throw "Path '$targetPath' must be an absolute Windows drive path (for example D:\VaultFiles)."
    }
    if ($trimmedPath.Substring(2).Contains(':')) {
        throw "Folder path cannot contain Alternate Data Streams (:)."
    }

    $reservedNames = @('CON','PRN','AUX','NUL','COM1','COM2','COM3','COM4','COM5','COM6','COM7','COM8','COM9','LPT1','LPT2','LPT3','LPT4','LPT5','LPT6','LPT7','LPT8','LPT9')
    $afterRoot = $trimmedPath.Substring(3)
    if ($afterRoot) {
        $segments = $afterRoot -split '[\\/]+' | Where-Object { $_ -ne '' }
        foreach ($seg in $segments) {
            if ($seg -match '[. ]$') {
                throw "Path segment '$seg' cannot end with a trailing dot or space."
            }
            $baseSeg = ($seg -split '\.')[0].ToUpperInvariant()
            if ($reservedNames -contains $baseSeg) {
                throw "Path segment '$seg' is a reserved Windows device name."
            }
            $lowerSeg = $seg.ToLowerInvariant()
            if ($lowerSeg -eq '$recycle.bin' -or $lowerSeg -eq 'system volume information') {
                throw "Cannot share protected system folder '$seg'."
            }
        }
    }

    $resolved = [System.IO.Path]::GetFullPath($trimmedPath)
    Assert-PolicyForPath $resolved $envPath

    if (-not (Test-Path -LiteralPath $resolved -PathType Container)) {
        throw "Folder '$resolved' does not exist or is not a directory. Please create or verify the folder first."
    }

    $canonical = Resolve-CanonicalPath $resolved
    Assert-PolicyForPath $canonical $envPath

    return $canonical
}

function Get-StorageRootsMap([string]$filePath) {
    $roots = [ordered]@{}
    if (-not (Test-Path -LiteralPath $filePath)) {
        return $roots
    }

    $lines = Get-Content -LiteralPath $filePath
    foreach ($line in $lines) {
        $trimmed = $line.Trim()
        if ($trimmed.StartsWith("STORAGE_ROOTS=")) {
            $val = $trimmed.Substring("STORAGE_ROOTS=".Length).Trim()
            if ($val) {
                $entries = $val -split ';'
                foreach ($entry in $entries) {
                    $entryTrimmed = $entry.Trim()
                    if (-not $entryTrimmed) { continue }
                    $pipeIdx = $entryTrimmed.IndexOf('|')
                    $eqIdx = $entryTrimmed.IndexOf('=')
                    $delimIdx = -1
                    if ($pipeIdx -gt 0 -and ($eqIdx -le 0 -or $pipeIdx -lt $eqIdx)) {
                        $delimIdx = $pipeIdx
                    } elseif ($eqIdx -gt 0) {
                        $delimIdx = $eqIdx
                    }
                    if ($delimIdx -gt 0) {
                        $n = $entryTrimmed.Substring(0, $delimIdx).Trim()
                        $p = $entryTrimmed.Substring($delimIdx + 1).Trim()
                        $roots[$n] = $p
                    }
                }
            }
        }
    }
    return $roots
}

function Save-StorageRootsMap([string]$filePath, [System.Collections.IDictionary]$roots) {
    $entries = @()
    foreach ($key in $roots.Keys) {
        $entries += "$key=$($roots[$key])"
    }
    $rootsLine = "STORAGE_ROOTS=" + ($entries -join ';')

    if (-not (Test-Path -LiteralPath $filePath)) {
        Set-Content -LiteralPath $filePath -Value @($rootsLine) -Encoding utf8
        return
    }

    $lines = Get-Content -LiteralPath $filePath
    $found = $false
    $newLines = @()

    foreach ($line in $lines) {
        if ($line.Trim().StartsWith("STORAGE_ROOTS=")) {
            $newLines += $rootsLine
            $found = $true
        } else {
            $newLines += $line
        }
    }

    if (-not $found) {
        $newLines += $rootsLine
    }

    $tempFile = "$filePath.tmp." + [System.Guid]::NewGuid().ToString("N")
    [System.IO.File]::WriteAllLines($tempFile, $newLines, [System.Text.Encoding]::UTF8)
    Move-Item -LiteralPath $tempFile -Destination $filePath -Force
}

function Restart-HomeVaultService() {
    $taskName = "HomeVault"
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($task) {
        Write-Host "Restarting Scheduled Task '$taskName' to apply changes..." -ForegroundColor Cyan
        Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 600
        Start-ScheduledTask -TaskName $taskName
        Write-Host "Home Vault service restarted successfully." -ForegroundColor Green
    } else {
        Write-Host "Note: Scheduled Task '$taskName' is not installed." -ForegroundColor Yellow
        Write-Host "If running Home Vault in a terminal, restart the node process to reload shares." -ForegroundColor Yellow
    }
}

function Invoke-ListShares([string]$envPath) {
    $roots = Get-StorageRootsMap $envPath
    Write-Host "`nConfigured Shared Folders (In Place):" -ForegroundColor Cyan
    Write-Host "======================================"
    if ($roots.Count -eq 0) {
        Write-Host "  No shared folders configured. Use -Add or choose option [2] to add one." -ForegroundColor Yellow
    } else {
        $index = 1
        foreach ($k in $roots.Keys) {
            $p = $roots[$k]
            $exists = Test-Path -LiteralPath $p -PathType Container
            $status = if ($exists) { "OK (In place)" } else { "MISSING DIRECTORY" }
            Write-Host "  [$index] $k -> $p  [$status]"
            $index++
        }
    }
    Write-Host "======================================`n"
}

function Invoke-AddShare([string]$envPath, [string]$shareName, [string]$sharePath, [switch]$skipRestart) {
    $roots = Get-StorageRootsMap $envPath

    if (-not $sharePath) {
        $csPath = Join-Path $scriptDir "scripts\FolderPicker.cs"
        if (Test-Path -LiteralPath $csPath) {
            try {
                if (-not ([System.Management.Automation.PSTypeName]'HomeVault.FolderPicker').Type) {
                    Add-Type -Path $csPath -ReferencedAssemblies System.Windows.Forms
                }
                $sharePath = [HomeVault.FolderPicker]::ShowDialog()
            } catch {
                $sharePath = $null
            }
        }

        if (-not $sharePath) {
            Add-Type -AssemblyName System.Windows.Forms
            $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
            $dialog.Description = "Select a folder on this PC to share in Home Vault in place"
            $dialog.ShowNewFolderButton = $true
            $winRes = $dialog.ShowDialog()
            if ($winRes -eq [System.Windows.Forms.DialogResult]::OK -and $dialog.SelectedPath) {
                $sharePath = $dialog.SelectedPath
            }
        }

        if (-not $sharePath) {
            Write-Host "Folder selection cancelled." -ForegroundColor Yellow
            return
        }
    }

    if (-not $shareName) {
        $defaultName = [System.IO.Path]::GetFileName($sharePath.TrimEnd('\', '/'))
        if (-not $defaultName) { $defaultName = "SharedFolder" }
        $inputName = Read-Host "Enter a friendly display name for this folder (default: '$defaultName')"
        $shareName = if ($inputName.Trim()) { $inputName.Trim() } else { $defaultName }
    }

    $validPath = Validate-ShareTarget $shareName $sharePath $envPath
    $cleanName = $shareName.Trim()

    foreach ($existingKey in $roots.Keys) {
        if ($existingKey.ToLowerInvariant() -eq $cleanName.ToLowerInvariant()) {
            throw "A shared folder named '$cleanName' already exists. Choose a different name or remove the existing share first."
        }
        $exPath = $roots[$existingKey]
        if ($exPath) {
            $exCanon = Resolve-CanonicalPath ([System.IO.Path]::GetFullPath($exPath))
            if ((Test-IsSubpathOrSame $exCanon $validPath) -or (Test-IsSubpathOrSame $validPath $exCanon)) {
                throw "Target '$validPath' overlaps with existing shared folder '$existingKey' ('$exCanon')."
            }
        }
    }

    $roots[$cleanName] = $validPath
    Save-StorageRootsMap $envPath $roots

    Write-Host "`nSuccessfully shared folder '$cleanName' at '$validPath' in place." -ForegroundColor Green
    Write-Host "Nothing was copied or duplicated. Files remain at their original location." -ForegroundColor Green

    if (-not $skipRestart) {
        Restart-HomeVaultService
    }
}

function Invoke-RemoveShare([string]$envPath, [string]$shareName, [switch]$skipRestart) {
    $roots = Get-StorageRootsMap $envPath
    if ($roots.Count -eq 0) {
        Write-Host "No shared folders are currently configured." -ForegroundColor Yellow
        return
    }
    if ($roots.Count -le 1) {
        throw "Refusing to remove the last remaining shared folder. At least one shared folder must stay configured."
    }

    if (-not $shareName) {
        Write-Host "`nSelect a folder to stop sharing:"
        $keys = [string[]]$roots.Keys
        for ($i = 0; $i -lt $keys.Length; $i++) {
            Write-Host "  [$($i+1)] $($keys[$i]) -> $($roots[$keys[$i]])"
        }
        $pick = Read-Host "Enter number to remove (1-$($keys.Length)) or 'c' to cancel"
        if ($pick -eq 'c' -or -not ($pick -as [int])) {
            Write-Host "Cancelled." -ForegroundColor Yellow
            return
        }
        $idx = [int]$pick - 1
        if ($idx -lt 0 -or $idx -ge $keys.Length) {
            Write-Host "Invalid selection." -ForegroundColor Red
            return
        }
        $shareName = $keys[$idx]
    }

    if (-not $roots.Contains($shareName)) {
        throw "Shared folder '$shareName' was not found in $envPath."
    }

    $origPath = $roots[$shareName]
    $roots.Remove($shareName)
    Save-StorageRootsMap $envPath $roots

    Write-Host "`nStopped sharing folder '$shareName'." -ForegroundColor Green
    Write-Host "Original folder '$origPath' and all files remain completely untouched on disk." -ForegroundColor Green

    if (-not $skipRestart) {
        Restart-HomeVaultService
    }
}

# Execution Dispatch
$envFullPath = [System.IO.Path]::GetFullPath($EnvFile)

if ($List) {
    Invoke-ListShares $envFullPath
    exit 0
}

if ($Add) {
    Invoke-AddShare $envFullPath $Name $Path $NoRestart
    exit 0
}

if ($Remove) {
    Invoke-RemoveShare $envFullPath $Name $NoRestart
    exit 0
}

# Interactive Menu when no CLI flags provided
while ($true) {
    Write-Host "`n========================================================" -ForegroundColor Cyan
    Write-Host " Home Vault - In-Place Shared Folder Manager" -ForegroundColor Cyan
    Write-Host "========================================================" -ForegroundColor Cyan
    Write-Host " [1] List shared folders"
    Write-Host " [2] Add a shared folder (native folder picker)"
    Write-Host " [3] Remove a shared folder (stops sharing, never deletes files)"
    Write-Host " [4] Exit"
    $choice = Read-Host "Select an option (1-4)"

    switch ($choice) {
        "1" {
            Invoke-ListShares $envFullPath
        }
        "2" {
            try {
                Invoke-AddShare $envFullPath $Name $Path $NoRestart
            } catch {
                Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
            }
        }
        "3" {
            try {
                Invoke-RemoveShare $envFullPath $Name $NoRestart
            } catch {
                Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
            }
        }
        "4" {
            Write-Host "Exiting."
            exit 0
        }
        default {
            Write-Host "Invalid option. Please choose 1, 2, 3, or 4." -ForegroundColor Yellow
        }
    }
}
