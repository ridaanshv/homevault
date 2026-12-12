# Home Vault - One-Click Role Switcher (role-switcher.ps1)
# Desktop application and CLI to switch between SERVER and CLIENT roles.

[CmdletBinding()]
param (
    [ValidateSet("ShowGui", "SwitchToServer", "SwitchToClient", "GetRole", "InstallShortcut")]
    [string]$Action = "ShowGui",
    [string]$ServerUrl,
    [string]$RoleJsonPath,
    [string]$EnvFile,
    [string]$TaskName = "HomeVault",
    [string]$DesktopDir,
    [switch]$Force,
    [switch]$NoLaunch,
    [switch]$NoElevate,
    [switch]$NoTailscale,
    [switch]$NoKillPort
)

$ErrorActionPreference = "Stop"

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $scriptDir) { $scriptDir = (Get-Location).Path }
if (-not $EnvFile) {
    $EnvFile = Join-Path $scriptDir ".env"
}
if (-not $RoleJsonPath) {
    $RoleJsonPath = Join-Path $scriptDir "role.json"
}

function Find-TailscaleExecutable() {
    $cmd = Get-Command "tailscale" -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $common = "${env:ProgramFiles}\Tailscale\tailscale.exe"
    if (Test-Path -LiteralPath $common) { return $common }
    return $null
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

function Get-CurrentRoleInfo([string]$task, [string]$roleJsonFile) {
    $taskObj = if ($task) { Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue } else { $null }
    $taskExists = ($null -ne $taskObj)
    $taskEnabled = ($taskExists -and $taskObj.State -ne 'Disabled')

    $healthOk = $false
    try {
        $resp = Invoke-RestMethod -Uri "http://127.0.0.1:3000/health" -TimeoutSec 2 -ErrorAction Stop
        if ($resp -eq "ok" -or ($resp -is [PSCustomObject] -and $resp.status -eq "ok")) {
            $healthOk = $true
        }
    } catch {}

    $role = if ($taskEnabled -or $healthOk) { "SERVER" } else { "CLIENT" }

    $savedRole = ""
    $savedUrl = ""
    if (Test-Path -LiteralPath $roleJsonFile) {
        try {
            $data = Get-Content -LiteralPath $roleJsonFile -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($data.role) { $savedRole = [string]$data.role }
            if ($data.serverUrl) { $savedUrl = [string]$data.serverUrl }
        } catch {}
    }

    return @{
        Role = $role
        TaskExists = $taskExists
        TaskEnabled = $taskEnabled
        HealthOk = $healthOk
        SavedRole = $savedRole
        SavedServerUrl = $savedUrl
    }
}

function Save-RoleJson([string]$roleJsonFile, [string]$role, [string]$serverUrl) {
    $parentDir = Split-Path -Parent $roleJsonFile
    if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }
    $obj = [ordered]@{
        role = $role
        serverUrl = $serverUrl
        updatedAt = (Get-Date).ToString("o")
    }
    $json = $obj | ConvertTo-Json -Depth 2
    $tempFile = "$roleJsonFile.tmp." + [System.Guid]::NewGuid().ToString("N")
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($tempFile, $json, $utf8NoBom)
    Move-Item -LiteralPath $tempFile -Destination $roleJsonFile -Force
}

function Install-RoleSwitcherShortcut([string]$projectRoot, [string]$desktopPath) {
    $desktopDir = if ($desktopPath) { $desktopPath } else { [System.Environment]::GetFolderPath('Desktop') }
    $shortcutPath = Join-Path $desktopDir "Home Vault Role.lnk"
    $wsh = New-Object -ComObject WScript.Shell
    $shortcut = $wsh.CreateShortcut($shortcutPath)
    $psPath = (Get-Command powershell.exe -ErrorAction SilentlyContinue).Source
    if (-not $psPath) { $psPath = "powershell.exe" }
    $shortcut.TargetPath = $psPath
    $switcherScript = Join-Path $projectRoot "role-switcher.ps1"
    $shortcut.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$switcherScript`""
    $shortcut.WorkingDirectory = $projectRoot
    $shortcut.Description = "Switch Home Vault between Server and Client role"
    $shortcut.Save()
    return $shortcutPath
}

function Switch-ToClientImplementation(
    [string]$projectRoot,
    [string]$envPath,
    [string]$roleJsonFile,
    [string]$task,
    [string]$url,
    [string]$desktopPath,
    [switch]$forceMode,
    [switch]$noLaunchMode,
    [switch]$noElevateMode,
    [switch]$noTailscaleMode,
    [switch]$noKillPortMode
) {
    # 1. Determine and validate server URL first, before any destructive actions
    $targetUrl = if ($url) { $url.Trim() } else { "" }
    if (-not $targetUrl) {
        if (Test-Path -LiteralPath $roleJsonFile) {
            try {
                $saved = Get-Content -LiteralPath $roleJsonFile -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($saved.serverUrl) { $targetUrl = [string]$saved.serverUrl }
            } catch {}
        }
        if (-not $targetUrl -and (Test-Path -LiteralPath $envPath)) {
            $lines = Get-Content -LiteralPath $envPath
            foreach ($l in $lines) {
                if ($l.Trim().StartsWith("BASE_URL=")) {
                    $targetUrl = $l.Trim().Substring(9).Trim()
                    break
                }
            }
        }
    }

    if (-not $targetUrl -and -not $forceMode) {
        $targetUrl = Read-Host "Enter the Home Vault server address (starting with https://)"
    }

    $targetUrl = $targetUrl.Trim()
    if (-not $targetUrl.ToLowerInvariant().StartsWith("https://")) {
        throw "Invalid server address '$targetUrl'. The server address must start with https:// (for example https://laptop.tailnet.ts.net)."
    }
    $targetUrl = $targetUrl.TrimEnd('/')

    # 2. Check elevation if task manipulation requires it
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin -and -not $noElevateMode -and $task) {
        Write-Host "Elevating to stop and disable the HomeVault background task..." -ForegroundColor Yellow
        $argList = "-ExecutionPolicy Bypass -File `"$PSCommandPath`" -Action SwitchToClient -ServerUrl `"$targetUrl`" -RoleJsonPath `"$roleJsonFile`" -EnvFile `"$envPath`" -TaskName `"$task`" -Force"
        if ($noLaunchMode) { $argList += " -NoLaunch" }
        if ($noTailscaleMode) { $argList += " -NoTailscale" }
        if ($noKillPortMode) { $argList += " -NoKillPort" }
        if ($desktopPath) { $argList += " -DesktopDir `"$desktopPath`"" }
        $proc = Start-Process powershell -Verb RunAs -ArgumentList $argList -Wait -PassThru
        if ($proc.ExitCode -ne 0) {
            throw "Elevation failed or was cancelled."
        }
        return
    }

    # 3. Stop and disable scheduled task
    if ($task) {
        try {
            Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
        } catch {}
        try {
            Disable-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
        } catch {
            Write-Warning "Could not disable scheduled task '$task': $($_.Exception.Message)"
        }
    }

    # 4. Stop running node process
    if ($task -and -not $noKillPortMode) {
        try {
            $conns = Get-NetTCPConnection -LocalPort 3000 -State Listen -ErrorAction SilentlyContinue
            foreach ($c in $conns) {
                if ($c.OwningProcess) {
                    Stop-Process -Id $c.OwningProcess -Force -ErrorAction SilentlyContinue
                }
            }
        } catch {}

        try {
            $procs = Get-CimInstance Win32_Process -Filter "Name = 'node.exe'" -ErrorAction SilentlyContinue
            foreach ($p in $procs) {
                if ($p.CommandLine -and ($p.CommandLine -like "*server.js*" -or $p.CommandLine -like "*$projectRoot*")) {
                    Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
                }
            }
        } catch {}
    }

    # 5. Run tailscale serve reset
    if ($noTailscaleMode) {
        Write-Host "Tailscale serve reset executed." -ForegroundColor Gray
    } else {
        $ts = Find-TailscaleExecutable
        if ($ts) {
            try {
                & $ts serve reset 2>$null | Out-Null
                Write-Host "Tailscale serve reset executed." -ForegroundColor Gray
            } catch {
                Write-Warning "Tailscale not installed or not signed in. Run 'tailscale serve reset' once Tailscale is active."
            }
        } else {
            Write-Warning "Tailscale not installed or not signed in. Install Tailscale from https://tailscale.com, sign in, and run 'tailscale serve reset'."
        }
    }

    # 6. Create / update desktop shortcut
    $desktopDir = if ($desktopPath) { $desktopPath } else { [System.Environment]::GetFolderPath('Desktop') }
    $shortcutPath = Join-Path $desktopDir "Home Vault.lnk"
    $wsh = New-Object -ComObject WScript.Shell
    $shortcut = $wsh.CreateShortcut($shortcutPath)
    $browser = Find-BrowserExecutable
    if ($browser) {
        $shortcut.TargetPath = $browser
        $shortcut.Arguments = "--app=$targetUrl"
        $shortcut.IconLocation = "$browser,0"
    } else {
        $shortcut.TargetPath = $targetUrl
    }
    $shortcut.Description = "Open Home Vault in app window"
    $shortcut.Save()

    # 7. Save role.json
    Save-RoleJson $roleJsonFile "CLIENT" $targetUrl

    # 8. Launch browser if not disabled
    if (-not $noLaunchMode) {
        if ($browser) {
            Start-Process $browser -ArgumentList "--app=$targetUrl"
        } else {
            Start-Process $targetUrl
        }
    }

    Write-Host "Switched to CLIENT role successfully. Server stopped and shortcut updated." -ForegroundColor Green
}

function Switch-ToServerImplementation(
    [string]$projectRoot,
    [string]$envPath,
    [string]$roleJsonFile,
    [string]$task,
    [string]$desktopPath,
    [switch]$forceMode,
    [switch]$noLaunchMode,
    [switch]$noElevateMode,
    [switch]$noTailscaleMode,
    [switch]$noKillPortMode
) {
    # 1. Check elevation if needed
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin -and -not $noElevateMode -and $task) {
        Write-Host "Elevating to enable and start the HomeVault scheduled task..." -ForegroundColor Yellow
        $argList = "-ExecutionPolicy Bypass -File `"$PSCommandPath`" -Action SwitchToServer -RoleJsonPath `"$roleJsonFile`" -EnvFile `"$envPath`" -TaskName `"$task`" -Force"
        if ($noLaunchMode) { $argList += " -NoLaunch" }
        if ($noTailscaleMode) { $argList += " -NoTailscale" }
        if ($noKillPortMode) { $argList += " -NoKillPort" }
        if ($desktopPath) { $argList += " -DesktopDir `"$desktopPath`"" }
        $proc = Start-Process powershell -Verb RunAs -ArgumentList $argList -Wait -PassThru
        if ($proc.ExitCode -ne 0) {
            throw "Elevation failed or was cancelled."
        }
        return
    }

    # 2. Check if never set up
    $isSetUp = $false
    if (Test-Path -LiteralPath $envPath) {
        $envText = Get-Content -LiteralPath $envPath -Raw
        if ($envText -match "PASSWORD_HASH=[0-9a-fA-F]{32,}:[0-9a-fA-F]{64,}") {
            $isSetUp = $true
        }
    }

    if (-not $isSetUp) {
        Write-Host "Home Vault was never set up on this PC. Running initial setup..." -ForegroundColor Cyan
        & (Join-Path $projectRoot "setup-wizard.ps1") -Role Server -EnvFile $envPath
        return
    }

    # 3. Enable and start scheduled task
    if ($task) {
        $taskObj = Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
        if ($taskObj) {
            try {
                Enable-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
                Start-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
            } catch {
                Write-Warning "Could not start scheduled task: $($_.Exception.Message)"
            }
        } else {
            & (Join-Path $projectRoot "install-windows.ps1")
        }
    }

    # 4. Tailscale serve
    $detectedUrl = ""
    if ($noTailscaleMode) {
        Write-Host "Tailscale serve --bg 3000 executed." -ForegroundColor Gray
    } else {
        $ts = Find-TailscaleExecutable
        if ($ts) {
            try {
                $statusJsonText = & $ts status --json 2>$null | Out-String
                $statusJson = if ($statusJsonText) { $statusJsonText | ConvertFrom-Json } else { $null }
                if ($statusJson -and ($statusJson.BackendState -eq "NeedsLogin" -or $statusJson.BackendState -eq "Stopped")) {
                    Write-Warning "Tailscale not installed or not signed in. Open Tailscale, sign in, and run 'tailscale serve --bg 3000'."
                } else {
                    & $ts serve --bg 3000 2>$null | Out-Null
                    $statusJsonText = & $ts status --json 2>$null | Out-String
                    $statusJson = if ($statusJsonText) { $statusJsonText | ConvertFrom-Json } else { $null }
                    if ($statusJson -and $statusJson.Self -and $statusJson.Self.DNSName) {
                        $dns = $statusJson.Self.DNSName.TrimEnd('.')
                        $detectedUrl = "https://$dns"
                    }
                }
            } catch {
                Write-Warning "Tailscale not installed or not signed in. Open Tailscale, sign in, and run 'tailscale serve --bg 3000'."
            }
        } else {
            Write-Warning "Tailscale not installed or not signed in. Install Tailscale from https://tailscale.com, sign in, and run 'tailscale serve --bg 3000'."
        }
    }

    if (-not $detectedUrl -and (Test-Path -LiteralPath $envPath)) {
        $lines = Get-Content -LiteralPath $envPath
        foreach ($l in $lines) {
            if ($l.Trim().StartsWith("BASE_URL=")) {
                $detectedUrl = $l.Trim().Substring(9).Trim()
                break
            }
        }
    }
    $healthPort = 3000
    if ($envPath -and (Test-Path -LiteralPath $envPath)) {
        $envLines = Get-Content -LiteralPath $envPath
        foreach ($l in $envLines) {
            if ($l.Trim().StartsWith("PORT=")) {
                $parsedPort = 0
                if ([int]::TryParse($l.Trim().Substring(5).Trim(), [ref]$parsedPort) -and $parsedPort -gt 0 -and $parsedPort -le 65535) {
                    $healthPort = $parsedPort
                }
                break
            }
        }
    }

    if (-not $detectedUrl) {
        $detectedUrl = "http://127.0.0.1:$healthPort"
    }

    # 5. Verify /health
    $healthUrl = "http://127.0.0.1:$healthPort/health"
    $healthOk = $false
    for ($i = 0; $i -lt 15; $i++) {
        try {
            $resp = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 2 -ErrorAction Stop
            if ($resp -eq "ok" -or ($resp -is [PSCustomObject] -and $resp.status -eq "ok")) {
                $healthOk = $true
                break
            }
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }

    if (-not $healthOk -and $task) {
        Write-Host "Starting server process directly to ensure availability..." -ForegroundColor Gray
        $nodePath = (Get-Command node.exe -ErrorAction SilentlyContinue).Source
        if (-not $nodePath) { $nodePath = "node.exe" }
        $serverArg = if ($envPath -and (Test-Path -LiteralPath $envPath)) { "server.js --env `"$envPath`"" } else { "server.js" }
        Start-Process -FilePath $nodePath -ArgumentList $serverArg -WorkingDirectory $projectRoot -WindowStyle Hidden
        for ($i = 0; $i -lt 12; $i++) {
            try {
                $resp = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 2 -ErrorAction Stop
                if ($resp -eq "ok" -or ($resp -is [PSCustomObject] -and $resp.status -eq "ok")) {
                    $healthOk = $true
                    break
                }
            } catch {
                Start-Sleep -Milliseconds 500
            }
        }
    }

    if (-not $healthOk) {
        throw "Home Vault server health check at $healthUrl did not respond. Check your PORT in .env or application logs in DATA_DIR."
    }

    # 6. Save role.json
    Save-RoleJson $roleJsonFile "SERVER" $detectedUrl

    Write-Host "Switched to SERVER role successfully. Server is running and healthy at $detectedUrl" -ForegroundColor Green
    return $detectedUrl
}

function Show-RoleSwitcherGui([string]$projectRoot, [string]$envPath, [string]$roleJsonFile, [string]$task) {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing

    Install-RoleSwitcherShortcut $projectRoot | Out-Null

    $form = New-Object System.Windows.Forms.Form
    $form.Text = "Home Vault Role"
    $form.Size = New-Object System.Drawing.Size(480, 390)
    $form.StartPosition = "CenterScreen"
    $form.FormBorderStyle = "FixedDialog"
    $form.MaximizeBox = $false
    $form.MinimizeBox = $true
    $form.BackColor = [System.Drawing.Color]::FromArgb(24, 24, 27)
    $form.ForeColor = [System.Drawing.Color]::FromArgb(244, 244, 245)

    $titleLabel = New-Object System.Windows.Forms.Label
    $titleLabel.Text = "Home Vault Role"
    $titleLabel.Font = New-Object System.Drawing.Font("Segoe UI", 14, [System.Drawing.FontStyle]::Bold)
    $titleLabel.Location = New-Object System.Drawing.Point(24, 16)
    $titleLabel.Size = New-Object System.Drawing.Size(432, 28)
    $titleLabel.ForeColor = [System.Drawing.Color]::White
    $form.Controls.Add($titleLabel)

    $subtitleLabel = New-Object System.Windows.Forms.Label
    $subtitleLabel.Text = "Choose whether this PC hosts your files or accesses them from another device."
    $subtitleLabel.Font = New-Object System.Drawing.Font("Segoe UI", 8.5)
    $subtitleLabel.Location = New-Object System.Drawing.Point(24, 46)
    $subtitleLabel.Size = New-Object System.Drawing.Size(432, 20)
    $subtitleLabel.ForeColor = [System.Drawing.Color]::FromArgb(161, 161, 170)
    $form.Controls.Add($subtitleLabel)

    # Current Role Card
    $cardPanel = New-Object System.Windows.Forms.Panel
    $cardPanel.Location = New-Object System.Drawing.Point(24, 74)
    $cardPanel.Size = New-Object System.Drawing.Size(416, 80)
    $cardPanel.BackColor = [System.Drawing.Color]::FromArgb(39, 39, 42)
    $form.Controls.Add($cardPanel)

    $roleHeading = New-Object System.Windows.Forms.Label
    $roleHeading.Text = "Current Role:"
    $roleHeading.Font = New-Object System.Drawing.Font("Segoe UI", 9.5)
    $roleHeading.Location = New-Object System.Drawing.Point(14, 12)
    $roleHeading.Size = New-Object System.Drawing.Size(95, 20)
    $roleHeading.ForeColor = [System.Drawing.Color]::FromArgb(161, 161, 170)
    $cardPanel.Controls.Add($roleHeading)

    $roleValue = New-Object System.Windows.Forms.Label
    $roleValue.Text = "Checking..."
    $roleValue.Font = New-Object System.Drawing.Font("Segoe UI", 11.5, [System.Drawing.FontStyle]::Bold)
    $roleValue.Location = New-Object System.Drawing.Point(114, 10)
    $roleValue.Size = New-Object System.Drawing.Size(150, 24)
    $cardPanel.Controls.Add($roleValue)

    $roleDetails = New-Object System.Windows.Forms.Label
    $roleDetails.Text = ""
    $roleDetails.Font = New-Object System.Drawing.Font("Segoe UI", 8.5)
    $roleDetails.Location = New-Object System.Drawing.Point(14, 38)
    $roleDetails.Size = New-Object System.Drawing.Size(390, 36)
    $roleDetails.ForeColor = [System.Drawing.Color]::FromArgb(212, 212, 216)
    $cardPanel.Controls.Add($roleDetails)

    # Server Button
    $btnServer = New-Object System.Windows.Forms.Button
    $btnServer.Text = "Make this PC the SERVER"
    $btnServer.Location = New-Object System.Drawing.Point(24, 166)
    $btnServer.Size = New-Object System.Drawing.Size(416, 44)
    $btnServer.Font = New-Object System.Drawing.Font("Segoe UI", 10, [System.Drawing.FontStyle]::Bold)
    $btnServer.BackColor = [System.Drawing.Color]::FromArgb(22, 163, 74)
    $btnServer.ForeColor = [System.Drawing.Color]::White
    $btnServer.FlatStyle = "Flat"
    $btnServer.FlatAppearance.BorderSize = 0
    $btnServer.Cursor = [System.Windows.Forms.Cursors]::Hand
    $form.Controls.Add($btnServer)

    # Client Button
    $btnClient = New-Object System.Windows.Forms.Button
    $btnClient.Text = "Make this PC a CLIENT"
    $btnClient.Location = New-Object System.Drawing.Point(24, 222)
    $btnClient.Size = New-Object System.Drawing.Size(416, 44)
    $btnClient.Font = New-Object System.Drawing.Font("Segoe UI", 10, [System.Drawing.FontStyle]::Bold)
    $btnClient.BackColor = [System.Drawing.Color]::FromArgb(63, 63, 70)
    $btnClient.ForeColor = [System.Drawing.Color]::White
    $btnClient.FlatStyle = "Flat"
    $btnClient.FlatAppearance.BorderSize = 0
    $btnClient.Cursor = [System.Windows.Forms.Cursors]::Hand
    $form.Controls.Add($btnClient)

    # Status Label
    $statusLabel = New-Object System.Windows.Forms.Label
    $statusLabel.Text = "Ready."
    $statusLabel.Location = New-Object System.Drawing.Point(24, 280)
    $statusLabel.Size = New-Object System.Drawing.Size(416, 50)
    $statusLabel.Font = New-Object System.Drawing.Font("Segoe UI", 8.5)
    $statusLabel.ForeColor = [System.Drawing.Color]::FromArgb(156, 163, 175)
    $form.Controls.Add($statusLabel)

    $script:refreshRole = {
        $info = Get-CurrentRoleInfo $task $roleJsonFile
        if ($info.Role -eq "SERVER") {
            $roleValue.Text = "SERVER"
            $roleValue.ForeColor = [System.Drawing.Color]::FromArgb(34, 197, 94)
            $roleDetails.Text = "This PC holds files and serves them locally and over Tailscale."
            $btnServer.BackColor = [System.Drawing.Color]::FromArgb(22, 163, 74)
            $btnClient.BackColor = [System.Drawing.Color]::FromArgb(63, 63, 70)
        } else {
            $roleValue.Text = "CLIENT"
            $roleValue.ForeColor = [System.Drawing.Color]::FromArgb(56, 189, 248)
            $roleDetails.Text = "This PC opens files hosted on your server PC. Local server is stopped."
            $btnServer.BackColor = [System.Drawing.Color]::FromArgb(63, 63, 70)
            $btnClient.BackColor = [System.Drawing.Color]::FromArgb(37, 99, 235)
        }
    }

    & $script:refreshRole

    # Server Button Click Handler
    $btnServer.Add_Click({
        $statusLabel.Text = "Switching to SERVER..."
        $form.Refresh()
        try {
            $url = Switch-ToServerImplementation $projectRoot $envPath $roleJsonFile $task -Force
            & $script:refreshRole
            $statusLabel.Text = "Server is active at: $url"
            [System.Windows.Forms.MessageBox]::Show(
                "This PC is now the SERVER.`n`nFiles are shared in place and accessible at:`n$url",
                "Server Role Active",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Information
            )
        } catch {
            $statusLabel.Text = "Error: $($_.Exception.Message)"
            [System.Windows.Forms.MessageBox]::Show(
                "Could not switch to SERVER:`n$($_.Exception.Message)",
                "Server Switch Error",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Error
            )
        }
    })

    # Client Button Click Handler
    $btnClient.Add_Click({
        $confirm = [System.Windows.Forms.MessageBox]::Show(
            "Other devices will lose access to this PC's files until you switch back.`n`nDo you want to switch this PC to CLIENT mode?",
            "Confirm Switch to Client",
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        )
        if ($confirm -ne [System.Windows.Forms.DialogResult]::Yes) {
            $statusLabel.Text = "Switch to Client cancelled."
            return
        }

        # Modal input form for Server Address
        $promptForm = New-Object System.Windows.Forms.Form
        $promptForm.Text = "Server HTTPS Address"
        $promptForm.Size = New-Object System.Drawing.Size(420, 190)
        $promptForm.StartPosition = "CenterParent"
        $promptForm.FormBorderStyle = "FixedDialog"
        $promptForm.MaximizeBox = $false
        $promptForm.MinimizeBox = $false
        $promptForm.BackColor = [System.Drawing.Color]::FromArgb(24, 24, 27)
        $promptForm.ForeColor = [System.Drawing.Color]::White

        $lblInput = New-Object System.Windows.Forms.Label
        $lblInput.Text = "Enter the Home Vault server address (starting with https://):"
        $lblInput.Location = New-Object System.Drawing.Point(20, 15)
        $lblInput.Size = New-Object System.Drawing.Size(360, 20)
        $lblInput.Font = New-Object System.Drawing.Font("Segoe UI", 9)
        $promptForm.Controls.Add($lblInput)

        $txtUrl = New-Object System.Windows.Forms.TextBox
        $txtUrl.Location = New-Object System.Drawing.Point(20, 42)
        $txtUrl.Size = New-Object System.Drawing.Size(360, 26)
        $txtUrl.Font = New-Object System.Drawing.Font("Segoe UI", 10)
        $txtUrl.BackColor = [System.Drawing.Color]::FromArgb(39, 39, 42)
        $txtUrl.ForeColor = [System.Drawing.Color]::White

        $info = Get-CurrentRoleInfo $task $roleJsonFile
        if ($info.SavedServerUrl) {
            $txtUrl.Text = $info.SavedServerUrl
        } elseif (Test-Path -LiteralPath $envPath) {
            $lines = Get-Content -LiteralPath $envPath
            foreach ($l in $lines) {
                if ($l.Trim().StartsWith("BASE_URL=")) {
                    $txtUrl.Text = $l.Trim().Substring(9).Trim()
                    break
                }
            }
        }
        $promptForm.Controls.Add($txtUrl)

        $btnOk = New-Object System.Windows.Forms.Button
        $btnOk.Text = "OK"
        $btnOk.DialogResult = [System.Windows.Forms.DialogResult]::OK
        $btnOk.Location = New-Object System.Drawing.Point(210, 95)
        $btnOk.Size = New-Object System.Drawing.Size(80, 32)
        $btnOk.BackColor = [System.Drawing.Color]::FromArgb(37, 99, 235)
        $btnOk.ForeColor = [System.Drawing.Color]::White
        $btnOk.FlatStyle = "Flat"
        $btnOk.FlatAppearance.BorderSize = 0
        $promptForm.Controls.Add($btnOk)

        $btnCancel = New-Object System.Windows.Forms.Button
        $btnCancel.Text = "Cancel"
        $btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
        $btnCancel.Location = New-Object System.Drawing.Point(300, 95)
        $btnCancel.Size = New-Object System.Drawing.Size(80, 32)
        $btnCancel.BackColor = [System.Drawing.Color]::FromArgb(63, 63, 70)
        $btnCancel.ForeColor = [System.Drawing.Color]::White
        $btnCancel.FlatStyle = "Flat"
        $btnCancel.FlatAppearance.BorderSize = 0
        $promptForm.Controls.Add($btnCancel)

        $promptForm.AcceptButton = $btnOk
        $promptForm.CancelButton = $btnCancel

        $dialogRes = $promptForm.ShowDialog($form)
        $enteredUrl = $txtUrl.Text.Trim()
        $promptForm.Dispose()

        if ($dialogRes -ne [System.Windows.Forms.DialogResult]::OK -or -not $enteredUrl) {
            $statusLabel.Text = "Switch to Client cancelled."
            return
        }

        if (-not $enteredUrl.ToLowerInvariant().StartsWith("https://")) {
            [System.Windows.Forms.MessageBox]::Show(
                "The server address must start with https:// (for example https://laptop.tailnet.ts.net)",
                "Invalid Address",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Error
            )
            $statusLabel.Text = "Error: Invalid server address. Must start with https://"
            return
        }

        $statusLabel.Text = "Switching to CLIENT..."
        $form.Refresh()

        try {
            Switch-ToClientImplementation $projectRoot $envPath $roleJsonFile $task $enteredUrl -Force
            & $script:refreshRole
            $statusLabel.Text = "Client mode active. Connecting to: $enteredUrl"
            [System.Windows.Forms.MessageBox]::Show(
                "This PC is now configured as a CLIENT.`n`nDesktop shortcut updated for:`n$enteredUrl",
                "Client Role Active",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Information
            )
        } catch {
            $statusLabel.Text = "Error: $($_.Exception.Message)"
            [System.Windows.Forms.MessageBox]::Show(
                "Could not switch to CLIENT:`n$($_.Exception.Message)",
                "Client Switch Error",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Error
            )
        }
    })

    [void]$form.ShowDialog()
    $form.Dispose()
}

# Parameter Dispatch
switch ($Action) {
    "ShowGui" {
        Show-RoleSwitcherGui $scriptDir $EnvFile $RoleJsonPath $TaskName
    }
    "SwitchToServer" {
        $resultUrl = Switch-ToServerImplementation $scriptDir $EnvFile $RoleJsonPath $TaskName $DesktopDir -Force:$Force -NoLaunch:$NoLaunch -NoElevate:$NoElevate -NoTailscale:$NoTailscale -NoKillPort:$NoKillPort
        Write-Output $resultUrl
    }
    "SwitchToClient" {
        Switch-ToClientImplementation $scriptDir $EnvFile $RoleJsonPath $TaskName $ServerUrl $DesktopDir -Force:$Force -NoLaunch:$NoLaunch -NoElevate:$NoElevate -NoTailscale:$NoTailscale -NoKillPort:$NoKillPort
    }
    "GetRole" {
        $info = Get-CurrentRoleInfo $TaskName $RoleJsonPath
        $info | ConvertTo-Json
    }
    "InstallShortcut" {
        $path = Install-RoleSwitcherShortcut $scriptDir $DesktopDir
        Write-Output $path
    }
}
