$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

$UserNode = Join-Path $env:LOCALAPPDATA "Programs\nodejs"
if (Test-Path (Join-Path $UserNode "node.exe")) {
    $env:Path = "$UserNode;$env:Path"
}

$VenvDir = Join-Path $RepoRoot ".venv"
$Ruff = Join-Path $VenvDir "Scripts\ruff.exe"
$Pytest = Join-Path $VenvDir "Scripts\pytest.exe"

if (-not (Test-Path $Pytest)) {
    throw "Virtual environment not initialized. Run ./scripts/setup.ps1 first."
}

Write-Output "=== 1. Ruff Lint ==="
& $Ruff check backend collector lab eval run.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output "=== 2. Ruff Format Check ==="
& $Ruff format --check backend collector lab eval run.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output "=== 3. Pytest ==="
& $Pytest
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output "=== 4. Frontend Typecheck & Vitest ==="
Push-Location (Join-Path $RepoRoot "frontend")
try {
    npm run typecheck
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    npm test
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

Write-Output "All checks passed."
