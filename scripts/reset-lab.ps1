$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$Simulate = Join-Path $RepoRoot "lab\simulate.py"
if (-not (Test-Path $Simulate)) {
    Write-Output "reset-lab.ps1 requires M2 (lab/simulate.py is not implemented in M0)."
    exit 0
}

& $VenvPython $Simulate --undo
