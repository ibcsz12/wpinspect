# wpinspect installer for Windows (PowerShell 5+ / 7+).
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallDir = if ($env:WPINSPECT_HOME) { $env:WPINSPECT_HOME } else { Join-Path $env:LOCALAPPDATA "wpinspect" }
$Venv = Join-Path $InstallDir "venv"
$BinDir = if ($env:WPINSPECT_BIN_DIR) { $env:WPINSPECT_BIN_DIR } else { Join-Path $InstallDir "bin" }

function Find-Python {
    foreach ($name in @("python", "py", "python3")) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd) {
            try {
                $ver = & $cmd.Source -c "import sys; print(sys.version_info[0]*100+sys.version_info[1])" 2>$null
                if ([int]$ver -ge 311) { return $cmd.Source }
            } catch { }
        }
    }
    return $null
}

$Python = Find-Python
if (-not $Python) {
    Write-Error "Python >= 3.11 not found. Install it from https://www.python.org/downloads/ (tick 'Add to PATH')."
    exit 1
}

Write-Host "Installing wpinspect into $InstallDir"
New-Item -ItemType Directory -Force -Path $InstallDir, $BinDir | Out-Null

if (-not (Test-Path (Join-Path $Venv "Scripts\python.exe"))) {
    Write-Host "  creating virtualenv"
    & $Python -m venv $Venv
}

$Wheel = Get-ChildItem -Path (Join-Path $ScriptDir "wheel") -Filter *.whl -ErrorAction SilentlyContinue | Select-Object -First 1
$Target = if ($Wheel) { $Wheel.FullName } else { $ScriptDir }
Write-Host "  installing package (dependencies come from PyPI)"
& (Join-Path $Venv "Scripts\python.exe") -m pip install --quiet --timeout 30 --retries 3 $Target
if ($LASTEXITCODE -ne 0) {
    Write-Error "pip install failed. Check internet access to PyPI and re-run."
    exit 1
}

$Shim = Join-Path $BinDir "wpinspect.cmd"
$Target = Join-Path $Venv "Scripts\wpinspect.exe"
"@echo off`r`n`"$Target`" %*" | Set-Content -Path $Shim -Encoding ASCII

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -notlike "*$BinDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$UserPath;$BinDir", "User")
    Write-Host "  added $BinDir to the user PATH (open a new terminal)"
}

Write-Host ""
Write-Host ("Installed: " + (& $Target --version))
Write-Host "Run: wpinspect https://example.com --no-banner"
