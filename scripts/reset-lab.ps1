$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    throw "Virtual environment not initialized. Run ./scripts/setup.ps1 first."
}

$env:LAB_MODE = "true"
& $VenvPython -m lab.simulate --undo
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& $VenvPython -m lab.make_sandbox --seed 42 --init-sentinel
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output "Lab sandbox reset to clean seeded state."
