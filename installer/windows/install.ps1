# SecScanner offline installer (called by setup.bat). No internet and no admin rights needed.
# Running it again upgrades in place and keeps config.yaml, the database, cache and reports.
param(
    [string]$InstallDir = "$env:LOCALAPPDATA\SecScanner",
    [switch]$NoPath                     # do not add the command to the user PATH
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$src = $PSScriptRoot

function Step($n, $text) { Write-Host "[$n/6] $text" -ForegroundColor Cyan }
function Copy-Dir($from, $to) {
    # robocopy is much faster than Copy-Item for thousands of files; exit codes below 8 mean success
    robocopy $from $to /E /NFL /NDL /NJH /NJS /NP /R:1 /W:1 | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "copy failed: $from -> $to (robocopy $LASTEXITCODE)" }
}

Write-Host "=============================================="
Write-Host " SecScanner offline installer (Windows)"
Write-Host " Install to: $InstallDir"
Write-Host "=============================================="

try {
    if (-not [Environment]::Is64BitOperatingSystem) { throw "64-bit Windows is required" }
    New-Item -ItemType Directory -Force $InstallDir | Out-Null
    $drive = (Get-Item $InstallDir).PSDrive
    if ($drive.Free -and $drive.Free -lt 4GB) { throw "need about 4 GB free on drive $($drive.Name):" }

    Step 1 "Unblocking downloaded files"
    Get-ChildItem $src -Recurse -File | Unblock-File

    Step 2 "Python 3.12 and security tools"
    foreach ($d in 'python', 'bin') {
        if (Test-Path "$InstallDir\$d") { Remove-Item -Recurse -Force "$InstallDir\$d" }
        Copy-Dir "$src\$d" "$InstallDir\$d"
    }

    Step 3 "Python packages (offline wheels)"
    & "$InstallDir\python\python.exe" -m pip install -q --no-index --find-links "$src\wheels" `
        --disable-pip-version-check --no-warn-script-location -r "$src\app\requirements.txt"
    if ($LASTEXITCODE -ne 0) { throw "pip install failed ($LASTEXITCODE)" }

    Step 4 "Trivy vulnerability DB"
    if (Test-Path "$InstallDir\trivy-cache") { Remove-Item -Recurse -Force "$InstallDir\trivy-cache" }
    Copy-Dir "$src\trivy-cache" "$InstallDir\trivy-cache"

    Step 5 "Scanner files"
    $cfg = "$InstallDir\app\config.yaml"
    $keptConfig = $false
    if ((Test-Path $cfg) -and ((Get-FileHash $cfg).Hash -ne (Get-FileHash "$src\app\config.yaml").Hash)) {
        $saved = Get-Content -Raw -Encoding UTF8 $cfg
        $keptConfig = $true
    }
    Copy-Dir "$src\app" "$InstallDir\app"
    if ($keptConfig) {
        Copy-Item "$src\app\config.yaml" "$InstallDir\app\config.yaml.new" -Force
        [IO.File]::WriteAllText($cfg, $saved)
    }

    Step 6 "Command 'secscanner'"
    $cmdDir = "$InstallDir\cmd"
    New-Item -ItemType Directory -Force $cmdDir | Out-Null
    $launcher = @"
@echo off
rem SecScanner launcher (offline install)
setlocal
set "SECSCANNER_HOME=%~dp0.."
set "PATH=%SECSCANNER_HOME%\bin;%SECSCANNER_HOME%\python;%SECSCANNER_HOME%\python\Scripts;%PATH%"
set "TRIVY_CACHE_DIR=%SECSCANNER_HOME%\trivy-cache"
set "PYTHONUTF8=1"
"%SECSCANNER_HOME%\python\python.exe" "%SECSCANNER_HOME%\app\main.py" %*
"@
    [IO.File]::WriteAllText("$cmdDir\secscanner.cmd", ($launcher -replace "`r?`n", "`r`n"))

    if (-not $NoPath) {
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        if (-not (($userPath -split ';') -contains $cmdDir)) {
            $newPath = if ($userPath) { "$userPath;$cmdDir" } else { $cmdDir }
            [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
        }
    }

    Write-Host ""
    & "$cmdDir\secscanner.cmd" tools          # FAIL lines for Ollama are expected when no AI is installed
    Write-Host ""
    Write-Host "Installed. Reports go to $InstallDir\app\reports" -ForegroundColor Green
    if ($keptConfig) { Write-Host "Your config.yaml was kept; the new default is config.yaml.new" }
    Write-Host "Open a NEW terminal (cmd or PowerShell) and try:  secscanner scan C:\path\to\project --no-ai"
    exit 0
}
catch {
    Write-Host ""
    Write-Host "INSTALL FAILED: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
