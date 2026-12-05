$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$MakeSandbox = Join-Path $RepoRoot "lab\make_sandbox.py"
if (-not (Test-Path $MakeSandbox)) {
    Write-Output "demo-prep.ps1 requires M2 (lab/make_sandbox.py is not implemented in M0)."
    exit 0
}

& $VenvPython $MakeSandbox --seed 42
