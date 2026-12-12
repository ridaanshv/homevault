param(
  [string]$DataDir = 'C:\HomeVaultData',
  [int]$RestartDelaySeconds = 5,
  [int]$MaxLogBytes = 5242880
)

$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$ServerJs = Join-Path $ProjectRoot 'server.js'
$NodeExe = 'C:\Program Files\nodejs\node.exe'
if (-not (Test-Path -LiteralPath $NodeExe)) {
  $cmd = Get-Command node -ErrorAction SilentlyContinue
  if ($cmd) { $NodeExe = $cmd.Source }
}

$LogDir = Join-Path $DataDir 'logs'
if (-not (Test-Path -LiteralPath $LogDir)) {
  New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
}

$LifecycleLog = Join-Path $LogDir 'service.log'
$OutLog = Join-Path $LogDir 'service-out.log'
$ErrLog = Join-Path $LogDir 'service-err.log'
$PidFile = Join-Path $LogDir 'service-node.pid'

function Write-ServiceLog {
  param([string]$Message)
  $ts = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK')
  Add-Content -LiteralPath $LifecycleLog -Value "[$ts] $Message" -Encoding UTF8 -ErrorAction SilentlyContinue
}

function Rotate-IfLarge {
  param([string]$Path, [int]$Limit)
  if (Test-Path -LiteralPath $Path) {
    $len = (Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue).Length
    if ($len -ge $Limit) {
      $bak = "$Path.1"
      Move-Item -LiteralPath $Path -Destination $bak -Force -ErrorAction SilentlyContinue
    }
  }
}

# Clean up any leftover child node.exe recorded by a previous wrapper run
if (Test-Path -LiteralPath $PidFile) {
  $oldPidRaw = (Get-Content -LiteralPath $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
  if ($oldPidRaw -match '^\d+$') {
    $oldProc = Get-Process -Id ([int]$oldPidRaw) -ErrorAction SilentlyContinue
    if ($oldProc -and $oldProc.ProcessName -eq 'node') {
      Write-ServiceLog "Stopping leftover node.exe PID $oldPidRaw"
      Stop-Process -Id $oldProc.Id -Force -ErrorAction SilentlyContinue
      Start-Sleep -Seconds 1
    }
  }
  Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
}

while ($true) {
  Rotate-IfLarge -Path $LifecycleLog -Limit $MaxLogBytes
  Rotate-IfLarge -Path $OutLog -Limit $MaxLogBytes
  Rotate-IfLarge -Path $ErrLog -Limit $MaxLogBytes

  Write-ServiceLog "Starting Home Vault: $NodeExe `"$ServerJs`""
  $proc = $null
  try {
    $proc = Start-Process -FilePath $NodeExe `
      -ArgumentList "`"$ServerJs`"" `
      -WorkingDirectory $ProjectRoot `
      -NoNewWindow `
      -PassThru `
      -RedirectStandardOutput $OutLog `
      -RedirectStandardError $ErrLog

    Set-Content -LiteralPath $PidFile -Value $proc.Id -Encoding ASCII -ErrorAction SilentlyContinue
    $proc.WaitForExit()
    $exitCode = $proc.ExitCode
    Write-ServiceLog "Home Vault exited with code $exitCode"
  } catch {
    Write-ServiceLog "Wrapper error: $($_.Exception.Message)"
  } finally {
    if ($proc -and -not $proc.HasExited) {
      Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
  }

  Start-Sleep -Seconds $RestartDelaySeconds
}
