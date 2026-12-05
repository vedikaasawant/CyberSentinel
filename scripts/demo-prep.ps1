$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$MakeSandbox = Join-Path $RepoRoot "lab\make_sandbox.py"
if (-not (Test-Path $VenvPython)) {
    throw "Virtual environment not initialized. Run ./scripts/setup.ps1 first."
}

& $VenvPython -m lab.make_sandbox --seed 42 --init-sentinel
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output "Demo sandbox prepared cleanly."
