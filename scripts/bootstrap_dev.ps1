#requires -Version 5.1
<#
.SYNOPSIS
    Safe, idempotent local development bootstrap for PhishGuard AI (Windows PowerShell).

.DESCRIPTION
    Creates a Python 3.12+ virtual environment (default: backend\.venv), installs
    the backend package in editable mode with dev dependencies, and creates a
    local .env with freshly generated secrets if (and only if) .env does not
    already exist. It never deletes files, never overwrites .env, never touches
    the repository-root .venv, and never starts Docker or any server.

    Re-running is safe: an existing venv is reused and packages are re-installed;
    an existing .env is left untouched.

.PARAMETER VenvDir
    Virtual environment directory. Default: backend\.venv (relative paths are
    resolved from the repository root).

.PARAMETER SkipInstall
    Only create/reuse the venv and ensure .env exists; skip pip install.

.PARAMETER SkipEnv
    Do not create .env.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\bootstrap_dev.ps1
#>
[CmdletBinding()]
param(
    [string]$VenvDir = "",
    [switch]$SkipInstall,
    [switch]$SkipEnv
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

if ([string]::IsNullOrWhiteSpace($VenvDir)) {
    $VenvDir = Join-Path $RepoRoot "backend\.venv"
} elseif (-not [System.IO.Path]::IsPathRooted($VenvDir)) {
    $VenvDir = Join-Path $RepoRoot $VenvDir
}
$VenvDir = [System.IO.Path]::GetFullPath($VenvDir)

function Find-Python312 {
    $candidates = @()
    foreach ($name in @("python", "python3", "py")) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd) { $candidates += $cmd.Source }
    }
    foreach ($candidate in $candidates) {
        try {
            & $candidate -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)" 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { return $candidate }
        } catch {
            # Try the next candidate.
        }
    }
    return $null
}

$python = Find-Python312
if (-not $python) {
    Write-Host "[FAIL] Python 3.12+ was not found on PATH. Install Python 3.12 or newer and re-run." -ForegroundColor Red
    exit 1
}

$venvPython = $null
if (Test-Path (Join-Path $VenvDir "Scripts\python.exe")) {
    $venvPython = Join-Path $VenvDir "Scripts\python.exe"
} elseif (Test-Path (Join-Path $VenvDir "bin\python")) {
    $venvPython = Join-Path $VenvDir "bin\python"
}

if (-not $venvPython) {
    if (Test-Path $VenvDir) {
        Write-Host "[FAIL] '$VenvDir' exists but is not a usable virtual environment. Remove it yourself or pass -VenvDir with a new path." -ForegroundColor Red
        exit 1
    }
    Write-Host "[..] Creating virtual environment at $VenvDir"
    & $python -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[FAIL] Could not create the virtual environment." -ForegroundColor Red
        exit 1
    }
    $venvPython = Join-Path $VenvDir "Scripts\python.exe"
    if (-not (Test-Path $venvPython)) { $venvPython = Join-Path $VenvDir "bin\python" }
} else {
    Write-Host "[OK] Reusing existing virtual environment at $VenvDir"
}

$backendDir = Join-Path $RepoRoot "backend"
$pyproject = Join-Path $backendDir "pyproject.toml"

if (-not $SkipInstall) {
    if (-not (Test-Path $pyproject)) {
        Write-Host "[warn] backend\pyproject.toml is not present yet; skipping pip install." -ForegroundColor Yellow
    } else {
        Write-Host "[..] Installing backend with dev dependencies (editable) into the venv..."
        Push-Location $backendDir
        try {
            & $venvPython -m pip install --disable-pip-version-check -e ".[dev]"
            if ($LASTEXITCODE -ne 0) {
                Write-Host "[FAIL] pip install -e `".[dev]`" failed. Review the output above." -ForegroundColor Red
                exit 1
            }
        } finally {
            Pop-Location
        }
        Write-Host "[OK] Backend installed in $VenvDir"
    }
}

$envPath = Join-Path $RepoRoot ".env"
if (-not $SkipEnv) {
    if (Test-Path $envPath) {
        Write-Host "[OK] .env already exists; left untouched."
    } else {
        Write-Host "[..] Generating local .env with fresh local-only secrets..."
        $generator = Join-Path $RepoRoot "scripts\generate_local_secrets.py"
        & $venvPython $generator --write-env --path $envPath
        if ($LASTEXITCODE -ne 0 -and -not (Test-Path $envPath)) {
            Write-Host "[warn] Could not create .env automatically. Run: python scripts\generate_local_secrets.py --write-env" -ForegroundColor Yellow
        }
    }
}

Write-Host ""
Write-Host "Next steps (run from the repository root; nothing was started for you):"
Write-Host "  1. Local data services (PostgreSQL, Redis, MinIO, Mailpit):"
Write-Host "       docker compose up -d"
Write-Host "  2. Backend API (from backend\, using the venv):"
Write-Host "       cd backend; & '$venvPython' -m uvicorn api.main:app --reload --port 8000"
Write-Host "  3. Worker (separate terminal, from backend\, optional if Celery is disabled):"
Write-Host "       cd backend; & '$venvPython' -m celery -A workers.celery_app worker -Q investigations,actions,maintenance --loglevel=INFO"
Write-Host "  4. Frontend (separate terminal):"
Write-Host "       cd frontend; npm ci; npm run dev"
Write-Host "  5. Browser extension prototype (Phase 6): load browser-extension\ unpacked in Chrome/Edge."
Write-Host "  6. Smoke check once the API is running:"
Write-Host "       & '$venvPython' scripts\smoke_test.py --base-url http://localhost:8000"
Write-Host ""
Write-Host "Keep .env local. Never commit it or reuse its generated secrets outside development."
