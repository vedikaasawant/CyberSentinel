$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

$UserNode = Join-Path $env:LOCALAPPDATA "Programs\nodejs"
if (Test-Path (Join-Path $UserNode "node.exe")) {
    $env:Path = "$UserNode;$env:Path"
}

$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    throw "Virtual environment not initialized. Run ./scripts/setup.ps1 first."
}

Write-Output "Starting backend API (http://127.0.0.1:8787) and Vite dev server (http://127.0.0.1:5173)..."
$BackendProc = Start-Process -FilePath $VenvPython -ArgumentList "-m", "uvicorn", "backend.app.main:app", "--host", "127.0.0.1", "--port", "8787", "--reload" -PassThru -NoNewWindow
try {
    Push-Location (Join-Path $RepoRoot "frontend")
    npm run dev
} finally {
    Pop-Location
    if ($BackendProc -and -not $BackendProc.HasExited) {
        Stop-Process -Id $BackendProc.Id -Force -ErrorAction SilentlyContinue
    }
}
