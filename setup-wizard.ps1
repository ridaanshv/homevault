# Home Vault - First-Run Setup Wizard (setup-wizard.ps1)
# Configures a PC as either a SERVER (holds files) or CLIENT (opens server files).

[CmdletBinding()]
param (
    [ValidateSet("Server", "Client")]
    [string]$Role,
    [string]$ServerUrl,
    [string]$EnvFile,
    [switch]$SkipTask
)

$ErrorActionPreference = "Stop"

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $scriptDir) { $scriptDir = (Get-Location).Path }
if (-not $EnvFile) {
    $EnvFile = Join-Path $scriptDir ".env"
}

function Set-EnvVariable([string]$filePath, [string]$key, [string]$value) {
    $lines = if (Test-Path -LiteralPath $filePath) { Get-Content -LiteralPath $filePath } else { @() }
    $found = $false
    $newLines = @()
    foreach ($line in $lines) {
        if ($line.Trim().StartsWith("$key=")) {
            $newLines += "$key=$value"
            $found = $true
        } else {
            $newLines += $line
        }
    }
    if (-not $found) {
        $newLines += "$key=$value"
    }
    $tempFile = "$filePath.tmp." + [System.Guid]::NewGuid().ToString("N")
    [System.IO.File]::WriteAllLines($tempFile, $newLines, [System.Text.Encoding]::UTF8)
    Move-Item -LiteralPath $tempFile -Destination $filePath -Force
}

function Run-ServerSetup([string]$projectRoot, [string]$envPath, [switch]$skipTaskRegistration) {
    Write-Host "`n========================================================" -ForegroundColor Cyan
    Write-Host " Setting up Home Vault SERVER" -ForegroundColor Cyan
    Write-Host " This PC will store and share your files in place." -ForegroundColor Cyan
    Write-Host "========================================================" -ForegroundColor Cyan

    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin -and -not $skipTaskRegistration) {
        Write-Warning "Configuring the background boot task requires Administrator privileges."
        Write-Host "Relaunching Setup Wizard with Administrator elevation..." -ForegroundColor Yellow
        Start-Process powershell -Verb RunAs -ArgumentList "-ExecutionPolicy Bypass -File `"$PSCommandPath`" -Role Server"
        exit 0
    }

    # Step 1: Dependencies
    Write-Host "`n[Step 1/5] Installing server dependencies..." -ForegroundColor Cyan
    Push-Location $projectRoot
    try {
        & npm install --no-audit --no-fund
    } finally {
        Pop-Location
    }

    # Step 2: Password
    Write-Host "`n[Step 2/5] Setting vault password..." -ForegroundColor Cyan
    Push-Location $projectRoot
    try {
        & node scripts/set-password.js
    } finally {
        Pop-Location
    }

    # Step 3: Choose shared folders in place
    Write-Host "`n[Step 3/5] Choose folders to share in place..." -ForegroundColor Cyan
    Write-Host "Folders are shared directly where they are. Nothing will be copied or moved." -ForegroundColor Gray
    & (Join-Path $projectRoot "manage-shares.ps1") -EnvFile $envPath -Add -NoRestart

    # Step 4: Private network address (Tailscale)
    Write-Host "`n[Step 4/5] Detecting Tailscale private HTTPS address..." -ForegroundColor Cyan
    $tailscaleCmd = Get-Command "tailscale" -ErrorAction SilentlyContinue
    if (-not $tailscaleCmd) {
        $commonTsPath = "${env:ProgramFiles}\Tailscale\tailscale.exe"
        if (Test-Path -LiteralPath $commonTsPath) {
            $tailscaleCmd = [PSCustomObject]@{ Source = $commonTsPath }
        }
    }

    $detectedBaseUrl = ""
    if ($tailscaleCmd) {
        try {
            Write-Host "Configuring Tailscale serve on port 3000..." -ForegroundColor Gray
            & $tailscaleCmd.Source serve --bg 3000
            $statusJson = & $tailscaleCmd.Source status --json | ConvertFrom-Json
            if ($statusJson -and $statusJson.Self -and $statusJson.Self.DNSName) {
                $dns = $statusJson.Self.DNSName.TrimEnd('.')
                $detectedBaseUrl = "https://$dns"
                Set-EnvVariable $envPath "BASE_URL" $detectedBaseUrl
                Write-Host "Tailscale HTTPS address detected: $detectedBaseUrl" -ForegroundColor Green
            }
        } catch {
            Write-Warning "Could not automatically query Tailscale: $($_.Exception.Message)"
        }
    }

    if (-not $detectedBaseUrl) {
        Write-Host "Tailscale was not automatically detected on PATH." -ForegroundColor Yellow
        $userUrl = Read-Host "If you already have your Tailscale HTTPS URL, enter it now (or press Enter to skip)"
        if ($userUrl.Trim()) {
            $cleanUrl = $userUrl.Trim()
            if (-not $cleanUrl.StartsWith("https://", [System.StringComparison]::OrdinalIgnoreCase)) {
                $cleanUrl = "https://" + $cleanUrl
            }
            Set-EnvVariable $envPath "BASE_URL" $cleanUrl
            $detectedBaseUrl = $cleanUrl
            Write-Host "Saved BASE_URL=$cleanUrl in .env" -ForegroundColor Green
        }
    }

    # Step 5: Background auto-start task
    if (-not $skipTaskRegistration) {
        Write-Host "`n[Step 5/5] Registering background boot task..." -ForegroundColor Cyan
        & (Join-Path $projectRoot "install-windows.ps1")
    } else {
        Write-Host "`n[Step 5/5] Skipping background task registration (-SkipTask specified)." -ForegroundColor Yellow
    }

    # Save role.json outside any shared folder
    $roleJsonPath = Join-Path $projectRoot "role.json"
    $roleObj = [ordered]@{
        role = "SERVER"
        serverUrl = if ($detectedBaseUrl) { $detectedBaseUrl } else { "http://127.0.0.1:3000" }
        updatedAt = (Get-Date).ToString("o")
    }
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($roleJsonPath, ($roleObj | ConvertTo-Json -Depth 2), $utf8NoBom)

    # Install role switcher desktop shortcut
    try {
        $desktopDir = [System.Environment]::GetFolderPath('Desktop')
        $switcherScript = Join-Path $projectRoot "role-switcher.ps1"
        if (Test-Path -LiteralPath $switcherScript) {
            $wsh = New-Object -ComObject WScript.Shell
            $roleShortcut = $wsh.CreateShortcut((Join-Path $desktopDir "Home Vault Role.lnk"))
            $roleShortcut.TargetPath = "powershell.exe"
            $roleShortcut.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$switcherScript`""
            $roleShortcut.WorkingDirectory = $projectRoot
            $roleShortcut.Description = "Switch Home Vault between Server and Client role"
            $roleShortcut.Save()
        }
    } catch {}

    Write-Host "`n========================================================" -ForegroundColor Green
    Write-Host " SERVER SETUP COMPLETE" -ForegroundColor Green
    Write-Host "========================================================" -ForegroundColor Green
    if ($detectedBaseUrl) {
        Write-Host "Access Home Vault at: $detectedBaseUrl" -ForegroundColor Green
    } else {
        Write-Host "Access Home Vault locally at: http://127.0.0.1:3000" -ForegroundColor Green
        Write-Host "Expose over Tailscale using: tailscale serve --bg 3000" -ForegroundColor Yellow
    }
    Write-Host "Run manage-shares.ps1 at any time to add or remove shared folders." -ForegroundColor Cyan
}

function Find-BrowserExecutable() {
    $candidates = @(
        "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
        "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
        "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
        "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
        "$env:LOCALAPPDATA\Microsoft\Edge\Application\msedge.exe",
        "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe"
    )
    foreach ($cand in $candidates) {
        if ($cand -and (Test-Path -LiteralPath $cand)) {
            return $cand
        }
    }
    return $null
}

function Run-ClientSetup([string]$urlParam, [string]$projectRoot) {
    Write-Host "`n========================================================" -ForegroundColor Cyan
    Write-Host " Setting up Home Vault CLIENT" -ForegroundColor Cyan
    Write-Host " This PC opens files from your server PC over Tailscale." -ForegroundColor Cyan
    Write-Host "========================================================" -ForegroundColor Cyan

    $server = $urlParam
    while (-not $server -or -not $server.Trim().ToLowerInvariant().StartsWith("https://")) {
        if ($server) {
            Write-Host "Error: The server address must start with https:// (for example https://laptop.tailnet.ts.net)" -ForegroundColor Red
        }
        $server = Read-Host "Enter the Home Vault server address (starting with https://)"
    }
    $server = $server.Trim().TrimEnd('/')

    Write-Host "`nCreating desktop app shortcut for: $server" -ForegroundColor Cyan
    $desktopDir = [System.Environment]::GetFolderPath('Desktop')
    $shortcutPath = Join-Path $desktopDir "Home Vault.lnk"

    $wsh = New-Object -ComObject WScript.Shell
    $shortcut = $wsh.CreateShortcut($shortcutPath)

    $browser = Find-BrowserExecutable
    if ($browser) {
        $shortcut.TargetPath = $browser
        $shortcut.Arguments = "--app=$server"
        $shortcut.IconLocation = "$browser,0"
        Write-Host "Configured shortcut to launch in dedicated app window using: $browser" -ForegroundColor Gray
    } else {
        $shortcut.TargetPath = $server
    }
    $shortcut.Description = "Open Home Vault in app window"
    $shortcut.Save()

    # Also install the Home Vault Role switcher desktop shortcut
    if ($projectRoot) {
        $switcherScript = Join-Path $projectRoot "role-switcher.ps1"
        if (Test-Path -LiteralPath $switcherScript) {
            $roleShortcutPath = Join-Path $desktopDir "Home Vault Role.lnk"
            $roleShortcut = $wsh.CreateShortcut($roleShortcutPath)
            $roleShortcut.TargetPath = "powershell.exe"
            $roleShortcut.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$switcherScript`""
            $roleShortcut.WorkingDirectory = $projectRoot
            $roleShortcut.Description = "Switch Home Vault between Server and Client role"
            $roleShortcut.Save()
        }
    }

    Write-Host "`nDesktop shortcut created successfully at:" -ForegroundColor Green
    Write-Host "  $shortcutPath" -ForegroundColor Green

    Write-Host "`nImportant Network Reminder:" -ForegroundColor Yellow
    Write-Host "1. Ensure Tailscale is installed and connected to the same account on this PC." -ForegroundColor Yellow
    Write-Host "2. Phones are always clients: open $server in mobile Safari or Chrome and tap 'Add to Home Screen'." -ForegroundColor Yellow
}

# Entrypoint Dispatch
if (-not $Role) {
    Write-Host "`n========================================================" -ForegroundColor Cyan
    Write-Host " Home Vault - First-Run Setup Wizard" -ForegroundColor Cyan
    Write-Host "========================================================" -ForegroundColor Cyan
    Write-Host "Choose role for this PC:"
    Write-Host "  1) SERVER: this PC holds the files"
    Write-Host "  2) CLIENT: this PC opens files from the server PC"
    $choice = Read-Host "Select role (1 or 2)"
    if ($choice -eq "1" -or $choice.ToLowerInvariant() -eq "server") {
        $Role = "Server"
    } elseif ($choice -eq "2" -or $choice.ToLowerInvariant() -eq "client") {
        $Role = "Client"
    } else {
        Write-Host "Invalid choice. Please run the wizard again and select 1 or 2." -ForegroundColor Red
        exit 1
    }
}

if ($Role -eq "Server") {
    Run-ServerSetup $scriptDir $EnvFile $SkipTask
} elseif ($Role -eq "Client") {
    Run-ClientSetup $ServerUrl $scriptDir
}
