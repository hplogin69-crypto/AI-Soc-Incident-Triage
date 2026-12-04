param(
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$VenvPython = Join-Path $Root "venv\Scripts\python.exe"
$RootEnv = Join-Path $Root ".env"
$ConsoleEnv = Join-Path $Root "console\.env"
$LogsDir = Join-Path $Root "logs"
$PidFile = Join-Path $LogsDir "soc_pids.json"

if (-not (Test-Path $VenvPython)) {
    Write-Host "[ERROR] Project virtual environment Python not found at venv\Scripts\python.exe." -ForegroundColor Red
    exit 1
}

if (-not (Test-Path $RootEnv)) {
    Write-Host "[ERROR] Missing .env file in project root. Copy .env.example to .env and configure your keys." -ForegroundColor Red
    exit 1
}

if (-not (Test-Path $ConsoleEnv)) {
    Write-Host "[ERROR] Missing console\.env file. Run 'npm --prefix console run setup-env' first." -ForegroundColor Red
    exit 1
}

# Read ENGINE_API_KEY silently from .env without ever printing file contents or secrets
$EngineApiKey = ""
foreach ($line in Get-Content -Path $RootEnv -Encoding UTF8) {
    $trimmed = $line.Trim()
    if (-not $trimmed -or $trimmed.StartsWith("#")) {
        continue
    }
    if ($trimmed -match '^ENGINE_API_KEY\s*=\s*(.+)$') {
        $EngineApiKey = $Matches[1].Trim().Trim('"').Trim("'")
        break
    }
}

if ([string]::IsNullOrWhiteSpace($EngineApiKey) -or $EngineApiKey.StartsWith("replace-with-")) {
    Write-Host "[ERROR] ENGINE_API_KEY is missing or still a placeholder inside .env." -ForegroundColor Red
    exit 1
}

function Test-PortListening {
    param([int]$Port)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect("127.0.0.1", $Port, $null, $null)
        $connected = $iar.AsyncWaitHandle.WaitOne(400, $false)
        if (-not $connected) {
            return $false
        }
        $client.EndConnect($iar)
        return $true
    } catch {
        return $false
    } finally {
        $client.Dispose()
    }
}

function Wait-HttpHealthy {
    param(
        [string]$ServiceName,
        [string]$Url,
        [hashtable]$Headers = @{},
        [System.Diagnostics.Process]$ProcessObj = $null,
        [int]$TimeoutSeconds = 30
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if ($null -ne $ProcessObj -and $ProcessObj.HasExited) {
            Write-Host "[ERROR] $ServiceName exited prematurely (code $($ProcessObj.ExitCode))." -ForegroundColor Red
            return $false
        }
        try {
            $resp = Invoke-WebRequest -Uri $Url -Headers $Headers -Method GET -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
            if ($resp.StatusCode -eq 200) {
                return $true
            }
        } catch {
            # Service still warming up
        }
        Start-Sleep -Milliseconds 500
    }
    Write-Host "[ERROR] Timed out waiting for $ServiceName health check ($Url) after ${TimeoutSeconds}s." -ForegroundColor Red
    return $false
}

New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null

# Preserve any still-running PIDs from an earlier launch
$TrackedPids = @{}
if (Test-Path $PidFile) {
    try {
        $existingRaw = Get-Content -Path $PidFile -Raw -Encoding UTF8
        if (-not [string]::IsNullOrWhiteSpace($existingRaw)) {
            $parsed = $existingRaw | ConvertFrom-Json
            foreach ($prop in $parsed.PSObject.Properties) {
                $pidVal = [int]$prop.Value
                if ($pidVal -gt 0 -and (Get-Process -Id $pidVal -ErrorAction SilentlyContinue)) {
                    $TrackedPids[$prop.Name] = $pidVal
                }
            }
        }
    } catch {
        $TrackedPids = @{}
    }
}

$StartedThisRun = @{}
$Processes = @{}

# 1. Target Admission Portal (127.0.0.1:5000)
if (Test-PortListening -Port 5000) {
    Write-Host "[SKIP] Target Portal already listening on http://127.0.0.1:5000"
} else {
    Write-Host "[START] Target Portal (127.0.0.1:5000)..."
    $procPortal = Start-Process -FilePath $VenvPython -ArgumentList "app.py" -WorkingDirectory $Root -WindowStyle Minimized -PassThru
    $Processes["portal"] = $procPortal
    $TrackedPids["portal"] = $procPortal.Id
    $StartedThisRun["portal"] = $procPortal.Id
}

# 2. FastAPI Engine API (127.0.0.1:8000)
if (Test-PortListening -Port 8000) {
    Write-Host "[SKIP] Engine API already listening on http://127.0.0.1:8000"
} else {
    Write-Host "[START] Engine API (127.0.0.1:8000)..."
    $procEngine = Start-Process -FilePath $VenvPython -ArgumentList "-m", "uvicorn", "engine_api:app", "--host", "127.0.0.1", "--port", "8000" -WorkingDirectory $Root -WindowStyle Minimized -PassThru
    $Processes["engine"] = $procEngine
    $TrackedPids["engine"] = $procEngine.Id
    $StartedThisRun["engine"] = $procEngine.Id
}

# 3. Express/EJS SOC Console (127.0.0.1:3000)
if (Test-PortListening -Port 3000) {
    Write-Host "[SKIP] SOC Console already listening on http://127.0.0.1:3000"
} else {
    Write-Host "[START] SOC Console (127.0.0.1:3000)..."
    $procConsole = Start-Process -FilePath "cmd.exe" -ArgumentList "/c", "npm --prefix console start" -WorkingDirectory $Root -WindowStyle Minimized -PassThru
    $Processes["console"] = $procConsole
    $TrackedPids["console"] = $procConsole.Id
    $StartedThisRun["console"] = $procConsole.Id
}

# Persist tracked PIDs cleanly in git-ignored logs/soc_pids.json
$TrackedPids | ConvertTo-Json | Set-Content -Path $PidFile -Encoding UTF8

# Wait for all health checks
$okPortal = Wait-HttpHealthy -ServiceName "Target Portal" -Url "http://127.0.0.1:5000/healthz" -ProcessObj $Processes["portal"] -TimeoutSeconds 30
$okEngine = $okPortal -and (Wait-HttpHealthy -ServiceName "Engine API" -Url "http://127.0.0.1:8000/api/health" -Headers @{ "X-API-Key" = $EngineApiKey } -ProcessObj $Processes["engine"] -TimeoutSeconds 30)
$okConsole = $okEngine -and (Wait-HttpHealthy -ServiceName "SOC Console" -Url "http://127.0.0.1:3000/login" -ProcessObj $Processes["console"] -TimeoutSeconds 30)

if (-not ($okPortal -and $okEngine -and $okConsole)) {
    Write-Host "[CLEANUP] Startup health check failed; stopping newly launched processes..." -ForegroundColor Yellow
    foreach ($svc in $StartedThisRun.Keys) {
        $cleanPid = [int]$StartedThisRun[$svc]
        if ($cleanPid -gt 0) {
            & taskkill.exe /PID $cleanPid /T /F 2>$null | Out-Null
        }
        $TrackedPids.Remove($svc)
    }
    if ($TrackedPids.Count -gt 0) {
        $TrackedPids | ConvertTo-Json | Set-Content -Path $PidFile -Encoding UTF8
    } elseif (Test-Path $PidFile) {
        Remove-Item -Path $PidFile -Force -ErrorAction SilentlyContinue
    }
    exit 1
}

Write-Host ""
Write-Host "JECRC SOC Console stack is ready (127.0.0.1 only):" -ForegroundColor Green
Write-Host "  - Target Portal : http://127.0.0.1:5000"
Write-Host "  - Engine API    : http://127.0.0.1:8000/docs"
Write-Host "  - SOC Console   : http://127.0.0.1:3000"

if (-not $NoBrowser) {
    Start-Process "http://127.0.0.1:3000"
}
