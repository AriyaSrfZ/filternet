$ErrorActionPreference = "Stop"

$RepoZip = "https://github.com/v7lthronyx1/filternet/archive/refs/heads/main.zip"
$BaseDir = Join-Path $env:LOCALAPPDATA "FilterNet"
$VenvDir = Join-Path $BaseDir "venv"
$ScriptsDir = Join-Path $VenvDir "Scripts"

Write-Host ""
Write-Host "  FilterNet v2.0.0 - V7lthronyx Windows Installer" -ForegroundColor Cyan
Write-Host ""

$PyCmd = $null
if (Get-Command py -ErrorAction SilentlyContinue) {
    try {
        & py -3 --version | Out-Null
        if ($LASTEXITCODE -eq 0) { $PyCmd = @("py", "-3") }
    } catch {}
}
if (-not $PyCmd -and (Get-Command python -ErrorAction SilentlyContinue)) {
    $PyCmd = @("python")
}
if (-not $PyCmd) {
    Write-Host "  Error: Python 3.9+ not found. Install Python from https://python.org or Microsoft Store." -ForegroundColor Red
    exit 1
}

New-Item -ItemType Directory -Force -Path $BaseDir | Out-Null

if ($PyCmd.Length -eq 2) {
    & $PyCmd[0] $PyCmd[1] -m venv $VenvDir
} else {
    & $PyCmd[0] -m venv $VenvDir
}

$VenvPy = Join-Path $ScriptsDir "python.exe"
$VenvPip = Join-Path $ScriptsDir "pip.exe"

& $VenvPy -m pip install --upgrade pip | Out-Null

if (Get-Command git -ErrorAction SilentlyContinue) {
    & $VenvPip install --upgrade "git+https://github.com/v7lthronyx1/filternet.git"
} else {
    & $VenvPip install --upgrade $RepoZip
}

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $UserPath) { $UserPath = "" }
if ($UserPath -notlike "*$ScriptsDir*") {
    $NewPath = if ($UserPath.EndsWith(";")) { "$UserPath$ScriptsDir" } elseif ($UserPath -eq "") { $ScriptsDir } else { "$UserPath;$ScriptsDir" }
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
    $env:Path = "$env:Path;$ScriptsDir"
}

Write-Host ""
Write-Host "  Installed FilterNet to $ScriptsDir\filternet.exe" -ForegroundColor Green
Write-Host "  Open a new PowerShell/Terminal window and run: filternet" -ForegroundColor Yellow
Write-Host ""
