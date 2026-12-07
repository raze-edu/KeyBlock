#Requires -Version 5.1
<#
.SYNOPSIS
    Runs linting, tests, PyInstaller builds (KeyBlock.exe & keyblock-cli.exe), and CLI smoke test.
#>

$ErrorActionPreference = "Stop"

function Resolve-ToolPath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,
        [Parameter(Mandatory = $true)]
        [string]$RepoRoot
    )

    $venvCandidate = Join-Path $RepoRoot ".venv\Scripts\$Name.exe"
    if (Test-Path -LiteralPath $venvCandidate) {
        return $venvCandidate
    }

    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($null -ne $cmd) {
        return $cmd.Source
    }

    throw "Required tool '$Name' was not found in .venv\Scripts or PATH."
}

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Executable,
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments,
        [Parameter(Mandatory = $true)]
        [string]$StepName
    )

    Write-Host "==> $StepName" -ForegroundColor Cyan
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$StepName failed with exit code $LASTEXITCODE."
    }
}

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($repoRoot)) {
    $repoRoot = (Get-Location).Path
}

Push-Location $repoRoot
try {
    $ruffExe = Resolve-ToolPath -Name "ruff" -RepoRoot $repoRoot
    $pytestExe = Resolve-ToolPath -Name "pytest" -RepoRoot $repoRoot
    $pyinstallerExe = Resolve-ToolPath -Name "pyinstaller" -RepoRoot $repoRoot

    Invoke-Checked -Executable $ruffExe -Arguments @("check", ".") -StepName "Linting (ruff check .)"
    Invoke-Checked -Executable $pytestExe -Arguments @("-v") -StepName "Test suite (pytest -v)"

    Invoke-Checked -Executable $pyinstallerExe -Arguments @("--noconfirm", "--clean", "pyinstaller/keyblock_gui.spec") -StepName "Build KeyBlock.exe (GUI)"
    Invoke-Checked -Executable $pyinstallerExe -Arguments @("--noconfirm", "--clean", "pyinstaller/keyblock_cli.spec") -StepName "Build keyblock-cli.exe (CLI)"

    $guiExe = Join-Path $repoRoot "dist\KeyBlock.exe"
    $cliExe = Join-Path $repoRoot "dist\keyblock-cli.exe"
    if (-not (Test-Path -LiteralPath $guiExe)) {
        throw "Expected GUI executable not found: $guiExe"
    }
    if (-not (Test-Path -LiteralPath $cliExe)) {
        throw "Expected CLI executable not found: $cliExe"
    }

    $smokeDir = Join-Path $env:TEMP "keyblock_smoke_test"
    if (Test-Path -LiteralPath $smokeDir) {
        Remove-Item -LiteralPath $smokeDir -Recurse -Force
    }

    try {
        Invoke-Checked -Executable $cliExe -Arguments @("--vault-dir", $smokeDir, "status") -StepName "Smoke test (keyblock-cli.exe status)"
    }
    finally {
        if (Test-Path -LiteralPath $smokeDir) {
            Remove-Item -LiteralPath $smokeDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    Write-Host "Build and validation succeeded: $guiExe, $cliExe" -ForegroundColor Green
}
finally {
    Pop-Location
}
