$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$PidFile = Join-Path $Root "logs\soc_pids.json"

if (-not (Test-Path $PidFile)) {
    Write-Host "No tracked SOC PIDs found at logs\soc_pids.json. Nothing to stop."
    exit 0
}

$raw = Get-Content -Path $PidFile -Raw -Encoding UTF8
if ([string]::IsNullOrWhiteSpace($raw)) {
    Remove-Item -Path $PidFile -Force -ErrorAction SilentlyContinue
    Write-Host "Tracked PID file was empty and has been cleaned up."
    exit 0
}

try {
    $parsed = $raw | ConvertFrom-Json
} catch {
    Write-Host "[ERROR] logs\soc_pids.json is corrupted; refusing to guess processes by name." -ForegroundColor Red
    exit 1
}

foreach ($prop in $parsed.PSObject.Properties) {
    $name = [string]$prop.Name
    $pidVal = 0
    if (-not [int]::TryParse([string]$prop.Value, [ref]$pidVal) -or $pidVal -le 0) {
        continue
    }

    $proc = Get-Process -Id $pidVal -ErrorAction SilentlyContinue
    if ($null -eq $proc) {
        Write-Host "[OK] $name (tracked PID $pidVal) already exited."
        continue
    }

    # Stop strictly by tracked PID tree (/PID ... /T), never by process name
    & taskkill.exe /PID $pidVal /T /F 2>$null | Out-Null
    Start-Sleep -Milliseconds 300
    $stillRunning = Get-Process -Id $pidVal -ErrorAction SilentlyContinue
    if ($null -eq $stillRunning) {
        Write-Host "[STOPPED] $name (PID $pidVal)."
    } else {
        Write-Host "[WARN] $name (PID $pidVal) may still be exiting." -ForegroundColor Yellow
    }
}

Remove-Item -Path $PidFile -Force -ErrorAction SilentlyContinue
Write-Host "Launcher PID tracking cleared."
