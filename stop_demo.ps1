$ErrorActionPreference = "Stop"
$RepoRoot = $PSScriptRoot
$PidFile = Join-Path $RepoRoot "data\demo_pids.json"

if (-not (Test-Path $PidFile)) {
    Write-Output "No active CyberSentinel demo PID file found (data\demo_pids.json)."
    exit 0
}

try {
    $info = Get-Content -Path $PidFile -Raw | ConvertFrom-Json
    foreach ($prop in @("collector_pid", "api_pid")) {
        $procId = $info.$prop
        if ($procId) {
            $proc = Get-Process -Id ([int]$procId) -ErrorAction SilentlyContinue
            if ($proc) {
                Stop-Process -Id ([int]$procId) -Force -ErrorAction SilentlyContinue
                Write-Output "Stopped CyberSentinel process $prop (PID $procId)."
            }
        }
    }
} finally {
    Remove-Item -Path $PidFile -Force -ErrorAction SilentlyContinue
}

Write-Output "CyberSentinel demo processes stopped cleanly."
