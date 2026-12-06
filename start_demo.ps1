param(
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"
$RepoRoot = $PSScriptRoot
Set-Location $RepoRoot

$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    throw "Python virtual environment not found at '.venv'. Run .\scripts\setup.ps1 first."
}

$FrontendDist = Join-Path $RepoRoot "frontend\dist\index.html"
if (-not (Test-Path $FrontendDist)) {
    Write-Output "Building frontend production bundle..."
    Push-Location (Join-Path $RepoRoot "frontend")
    npm run build
    $buildCode = $LASTEXITCODE
    Pop-Location
    if ($buildCode -ne 0) {
        throw "Frontend build failed with exit code $buildCode."
    }
}

$PidFile = Join-Path $RepoRoot "data\demo_pids.json"
if (Test-Path $PidFile) {
    Write-Output "Existing demo PID file detected; cleaning up prior CyberSentinel demo processes..."
    & (Join-Path $RepoRoot "stop_demo.ps1")
}

if (-not (Test-Path "C:\CyberSentinelLab\sandbox\.cybersentinel_sandbox")) {
    Write-Output "Initializing synthetic lab sandbox..."
    & (Join-Path $RepoRoot "scripts\demo-prep.ps1")
}

& $VenvPython run.py --check-only
if ($LASTEXITCODE -ne 0) {
    throw "CyberSentinel preflight check failed."
}

$LogsDir = Join-Path $RepoRoot "data\logs"
New-Item -ItemType Directory -Force -Path $LogsDir | Out-Null

$ApiOutLog = Join-Path $LogsDir "demo_api.out.log"
$ApiErrLog = Join-Path $LogsDir "demo_api.err.log"
$ColOutLog = Join-Path $LogsDir "demo_collector.out.log"
$ColErrLog = Join-Path $LogsDir "demo_collector.err.log"

$env:LAB_MODE = "true"
$ApiProc = Start-Process `
    -FilePath $VenvPython `
    -ArgumentList "-m", "uvicorn", "backend.app.main:app", "--host", "127.0.0.1", "--port", "8787", "--log-level", "info" `
    -WorkingDirectory $RepoRoot `
    -RedirectStandardOutput $ApiOutLog `
    -RedirectStandardError $ApiErrLog `
    -PassThru `
    -WindowStyle Hidden

$Healthy = $false
for ($i = 0; $i -lt 50; $i++) {
    try {
        $resp = Invoke-RestMethod -Uri "http://127.0.0.1:8787/api/v1/health" -TimeoutSec 2
        if ($resp.status -eq "ok") {
            $Healthy = $true
            break
        }
    } catch {
        Start-Sleep -Milliseconds 300
    }
}

if (-not $Healthy) {
    if ($ApiProc -and -not $ApiProc.HasExited) {
        Stop-Process -Id $ApiProc.Id -Force -ErrorAction SilentlyContinue
    }
    throw "CyberSentinel API server did not become healthy on http://127.0.0.1:8787. Inspect $ApiErrLog."
}

$ColProc = Start-Process `
    -FilePath $VenvPython `
    -ArgumentList "-m", "collector.main" `
    -WorkingDirectory $RepoRoot `
    -RedirectStandardOutput $ColOutLog `
    -RedirectStandardError $ColErrLog `
    -PassThru `
    -WindowStyle Hidden

@{
    api_pid       = $ApiProc.Id
    collector_pid = $ColProc.Id
    started_at    = (Get-Date).ToUniversalTime().ToString("o")
} | ConvertTo-Json | Set-Content -Path $PidFile -Encoding UTF8

$TokenFile = Join-Path $RepoRoot "data\.api_token"
$OperatorToken = (Get-Content -Path $TokenFile -Raw).Trim()

Write-Output "CyberSentinel started cleanly."
Write-Output "  Web UI / API : http://127.0.0.1:8787 (tracked PIDs saved to data\demo_pids.json)"
Write-Output "  Stop cleanly : .\stop_demo.ps1"

if (-not $NoBrowser -and $OperatorToken) {
    Start-Process "http://127.0.0.1:8787/#token=$OperatorToken"
}
