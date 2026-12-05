$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

# Ensure user-local Node.js and Python 3.12 are discoverable in this session
$UserNode = Join-Path $env:LOCALAPPDATA "Programs\nodejs"
if (Test-Path (Join-Path $UserNode "node.exe")) {
    $env:Path = "$UserNode;$env:Path"
}

$Py312Exe = Join-Path $env:LOCALAPPDATA "Programs\Python\Python312\python.exe"
if (-not (Test-Path $Py312Exe)) {
    $PyCmd = Get-Command py -ErrorAction SilentlyContinue
    if ($PyCmd) {
        $Py312Exe = (& py -3.12 -c "import sys; print(sys.executable)" 2>$null)
    }
}
if (-not $Py312Exe -or -not (Test-Path $Py312Exe)) {
    throw "Python 3.12 not found. Install Python 3.12 and rerun setup.ps1."
}

$NodeCmd = Get-Command node -ErrorAction SilentlyContinue
$NpmCmd = Get-Command npm -ErrorAction SilentlyContinue
if (-not $NodeCmd -or -not $NpmCmd) {
    throw "Node.js / npm not found on PATH. Install Node.js LTS and rerun setup.ps1."
}

Write-Output "Using Python: $(& $Py312Exe --version)"
Write-Output "Using Node.js: $(node --version) | npm: $(npm --version)"

# 1. Create Python virtual environment
$VenvDir = Join-Path $RepoRoot ".venv"
if (-not (Test-Path (Join-Path $VenvDir "Scripts\python.exe"))) {
    Write-Output "Creating .venv with Python 3.12..."
    & $Py312Exe -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) { throw "venv creation failed with exit code $LASTEXITCODE" }
}

$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
& $VenvPython -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed with exit code $LASTEXITCODE" }

# 2. Install Python dependencies (use pinned requirements.lock if present, else pyproject.toml)
$LockFile = Join-Path $RepoRoot "requirements.lock"
if (Test-Path $LockFile) {
    Write-Output "Installing Python dependencies from requirements.lock..."
    & $VenvPython -m pip install -r $LockFile
    if ($LASTEXITCODE -ne 0) { throw "pip install from requirements.lock failed with exit code $LASTEXITCODE" }
    & $VenvPython -m pip install --no-deps -e .
    if ($LASTEXITCODE -ne 0) { throw "editable install failed with exit code $LASTEXITCODE" }
} else {
    Write-Output "Installing Python dependencies from pyproject.toml [dev]..."
    & $VenvPython -m pip install -e ".[dev]"
    if ($LASTEXITCODE -ne 0) { throw "pip install -e .[dev] failed with exit code $LASTEXITCODE" }
}

# 3. Install frontend dependencies and build static assets
Push-Location (Join-Path $RepoRoot "frontend")
try {
    if (Test-Path "package-lock.json") {
        Write-Output "Installing frontend dependencies with npm ci..."
        npm ci
        if ($LASTEXITCODE -ne 0) { throw "npm ci failed with exit code $LASTEXITCODE" }
    } else {
        Write-Output "Installing frontend dependencies with npm install..."
        npm install
        if ($LASTEXITCODE -ne 0) { throw "npm install failed with exit code $LASTEXITCODE" }
    }
    Write-Output "Building frontend bundle..."
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "npm run build failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}

# 4. Create safe local data directories and API token
$DataDir = Join-Path $RepoRoot "data"
foreach ($Sub in @("backup_repo", "quarantine", "logs")) {
    New-Item -ItemType Directory -Path (Join-Path $DataDir $Sub) -Force | Out-Null
}
$TokenFile = Join-Path $DataDir ".api_token"
if (-not (Test-Path $TokenFile)) {
    & $VenvPython -c "import secrets, pathlib; pathlib.Path(r'$TokenFile').write_text(secrets.token_urlsafe(32), encoding='utf-8')"
    Write-Output "Generated local API token in data/.api_token"
}

# 5. Create .env from .env.example if absent and generate collector HMAC secret silently
$EnvFile = Join-Path $RepoRoot ".env"
$EnvExample = Join-Path $RepoRoot ".env.example"
if (-not (Test-Path $EnvFile) -and (Test-Path $EnvExample)) {
    Copy-Item $EnvExample $EnvFile
    & $VenvPython -c "
import secrets, pathlib
p = pathlib.Path(r'$EnvFile')
text = p.read_text(encoding='utf-8')
secret = secrets.token_hex(32)
text = text.replace('CS_COLLECTOR_SECRET=change-me-generated-at-setup', f'CS_COLLECTOR_SECRET={secret}')
p.write_text(text, encoding='utf-8')
"
    Write-Output "Initialized .env from .env.example with a generated collector secret."
}

# 6. Establish controlled sandbox root boundary with sentinel file
$SandboxRoot = "C:\CyberSentinelLab\sandbox"
New-Item -ItemType Directory -Path $SandboxRoot -Force | Out-Null
$SentinelFile = Join-Path $SandboxRoot ".cybersentinel_sandbox"
if (-not (Test-Path $SentinelFile)) {
    Set-Content -Path $SentinelFile -Value "cybersentinel-synthetic-sandbox-v1" -Encoding UTF8
    Write-Output "Created sandbox sentinel at $SentinelFile"
}

# 7. Apply DB migrations / seed rules when M1+ migration module exists
$MigrateModule = Join-Path $RepoRoot "backend\app\db\migrate.py"
if (Test-Path $MigrateModule) {
    Write-Output "Applying SQLite migrations..."
    & $VenvPython -m backend.app.db.migrate
} else {
    Write-Output "Skipping DB migrations (not yet implemented in M0)."
}

Write-Output "CyberSentinel setup completed successfully."
