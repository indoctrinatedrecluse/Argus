<#
.SYNOPSIS
    Check, lint, test, build (with embedded ARGUS icon), and optionally package/install/run ARGUS.

.DESCRIPTION
    Supports PowerShell switches (-Run, -SkipTests, -Release, -Installer, -Version)
    and GNU-style flags (--run, --skip-tests, --release, --installer).

.EXAMPLE
    .\scripts\build.ps1
    .\scripts\build.ps1 -run
    .\scripts\build.ps1 -Release -Installer -Version 0.3.0-poc
#>
[CmdletBinding()]
param(
    [Alias("r")]
    [switch]$Run,

    [Alias("skip-tests")]
    [switch]$SkipTests,

    [switch]$Release,

    [switch]$Installer,

    [string]$Version = "",

    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$ErrorActionPreference = "Stop"

$CapturePath = ""
if ($ExtraArgs) {
    foreach ($arg in $ExtraArgs) {
        switch ($arg) {
            "--skip-tests" { $SkipTests = $true }
            "-skip-tests"  { $SkipTests = $true }
            "--release"    { $Release = $true }
            "-release"     { $Release = $true }
            "--installer"  { $Installer = $true }
            "-installer"   { $Installer = $true }
            "--run"        { $Run = $true }
            "-run"         { $Run = $true }
            "-h" { Get-Help $PSCommandPath; exit 0 }
            "--help" { Get-Help $PSCommandPath; exit 0 }
            default {
                if ($arg.StartsWith("-")) {
                    Write-Error "Unknown flag: $arg"
                    exit 2
                }
                if (-not $CapturePath) {
                    $CapturePath = $arg
                } else {
                    Write-Error "Unexpected extra argument: $arg"
                    exit 2
                }
            }
        }
    }
}

$RepoRoot = Split-Path -Parent $PSScriptRoot

if (-not $Version) {
    $modelFile = Join-Path $RepoRoot "argus_core\src\model.blood"
    $m = Select-String -Path $modelFile -Pattern 'engine_version\(\)\s*->\s*str\s*\{\s*"([^"]+)"' | Select-Object -First 1
    if ($m) { $Version = $m.Matches[0].Groups[1].Value } else { $Version = "0.3.0-poc" }
}
$Version = $Version.TrimStart("v")

function Find-Blood {
    $cmd = Get-Command blood -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $candidates = @(
        $(if ($env:BloodPATH) { Join-Path $env:BloodPATH "blood.exe" }),
        $(
            $userBp = [Environment]::GetEnvironmentVariable("BloodPATH", "User")
            if ($userBp) { Join-Path $userBp "blood.exe" }
        ),
        "C:\blood\bin\blood.exe"
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path -LiteralPath $c)) { return $c }
    }
    throw "Could not locate blood.exe. Set BloodPATH or add Blood's bin directory to PATH."
}

function Ensure-ClangOnPath {
    if (Get-Command clang -ErrorAction SilentlyContinue) { return }
    $llvmBin = "C:\Program Files\LLVM\bin"
    if (Test-Path -LiteralPath (Join-Path $llvmBin "clang.exe")) {
        $env:PATH = "$llvmBin;$env:PATH"
        return
    }
    throw "Could not locate clang.exe (Clang 16+ is required for native builds)."
}

function Find-Iscc {
    $cmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($p in @(
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe",
        (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe")
    )) {
        if ($p -and (Test-Path -LiteralPath $p)) { return $p }
    }
    return $null
}

function Invoke-Step {
    param([string]$Label, [scriptblock]$Action)
    Write-Host "==> $Label" -ForegroundColor Cyan
    & $Action
    if ($LASTEXITCODE -ne 0) {
        throw "$Label failed with exit code $LASTEXITCODE"
    }
}

$Blood = Find-Blood
Ensure-ClangOnPath

Write-Host "ARGUS build (root: $RepoRoot, version: $Version)" -ForegroundColor DarkGray
Write-Host "  blood: $Blood" -ForegroundColor DarkGray

Push-Location -LiteralPath $RepoRoot
try {
    Invoke-Step "blood check" { & $Blood check }
    Invoke-Step "blood lint"  { & $Blood lint }

    if ($SkipTests) {
        Write-Host "==> skipping tests (--skip-tests)" -ForegroundColor Yellow
    } else {
        Invoke-Step "blood test" { & $Blood test }
    }

    $TargetDir = Join-Path $RepoRoot "target"
    if (-not (Test-Path -LiteralPath $TargetDir)) {
        New-Item -ItemType Directory -Path $TargetDir | Out-Null
    }

    $CliOut = Join-Path $TargetDir "argus.exe"
    $UiOut  = Join-Path $TargetDir "argus_ui.exe"
    $IcoPath = Join-Path $RepoRoot "assets\argus.ico"

    $BuildMode = if ($Release) { "--release" } else { "--dev" }
    Invoke-Step "blood build argus_cli ($BuildMode)" { & $Blood build $BuildMode argus_cli.main -o $CliOut }
    Invoke-Step "blood build argus_ui ($BuildMode)"  { & $Blood build $BuildMode argus_ui.main -o $UiOut }

    if (Test-Path -LiteralPath $IcoPath) {
        $EmbedScript = Join-Path $PSScriptRoot "embed_icon.ps1"
        Write-Host "==> embedding app icon into executables" -ForegroundColor Cyan
        & $EmbedScript -ExePath $CliOut -IcoPath $IcoPath
        & $EmbedScript -ExePath $UiOut  -IcoPath $IcoPath
    } else {
        Write-Host "==> warning: $IcoPath not found (run scripts\generate_icon.ps1)" -ForegroundColor Yellow
    }

    Write-Host "Build complete:" -ForegroundColor Green
    Write-Host "  CLI: $CliOut"
    Write-Host "  UI:  $UiOut"

    $DistDir = Join-Path $RepoRoot "dist"
    if ($Release) {
        $StageDir = Join-Path $DistDir "argus-v$Version-windows-x64-portable"
        $ZipOut   = Join-Path $DistDir "argus-v$Version-windows-x64-portable.zip"
        if (Test-Path -LiteralPath $StageDir) { Remove-Item -Recurse -Force -LiteralPath $StageDir }
        if (Test-Path -LiteralPath $ZipOut) { Remove-Item -Force -LiteralPath $ZipOut }
        New-Item -ItemType Directory -Force -Path (Join-Path $StageDir "fixtures") | Out-Null
        New-Item -ItemType Directory -Force -Path (Join-Path $StageDir "assets") | Out-Null
        Copy-Item -LiteralPath $CliOut -Destination $StageDir
        Copy-Item -LiteralPath $UiOut -Destination $StageDir
        Copy-Item -LiteralPath (Join-Path $RepoRoot "LICENSE") -Destination $StageDir
        Copy-Item -LiteralPath (Join-Path $RepoRoot "NOTICE") -Destination $StageDir
        Copy-Item -LiteralPath (Join-Path $RepoRoot "README.md") -Destination $StageDir
        if (Test-Path -LiteralPath $IcoPath) {
            Copy-Item -LiteralPath $IcoPath -Destination (Join-Path $StageDir "assets")
        }
        Copy-Item -LiteralPath (Join-Path $RepoRoot "fixtures\mixed_protocols.pcap") -Destination (Join-Path $StageDir "fixtures")
        Copy-Item -LiteralPath (Join-Path $RepoRoot "fixtures\README.md") -Destination (Join-Path $StageDir "fixtures")
        Compress-Archive -Path "$StageDir\*" -DestinationPath $ZipOut -Force
        $Hash = (Get-FileHash -Path $ZipOut -Algorithm SHA256).Hash.ToLower()
        Write-Host "Portable bundle: $ZipOut" -ForegroundColor Green
        Write-Host "  SHA-256: $Hash"
    }

    if ($Installer) {
        $Iscc = Find-Iscc
        if (-not $Iscc) {
            throw "Inno Setup 6 (ISCC.exe) not found. Install Inno Setup 6 (e.g. 'choco install innosetup -y' or 'winget install JRSoftware.InnoSetup')."
        }
        $IssPath = Join-Path $RepoRoot "installer\argus.iss"
        Invoke-Step "building Windows Setup installer (Inno Setup)" {
            & $Iscc "/DMyAppVersion=$Version" $IssPath
        }
        $SetupExe = Join-Path $DistDir "argus-v$Version-windows-x64-setup.exe"
        $SetupHash = (Get-FileHash -Path $SetupExe -Algorithm SHA256).Hash.ToLower()
        Write-Host "Setup installer: $SetupExe" -ForegroundColor Green
        Write-Host "  SHA-256: $SetupHash"
    }

    if ($Run) {
        Write-Host "==> launching argus_ui.exe" -ForegroundColor Cyan
        if ($CapturePath) {
            & $UiOut $CapturePath
        } else {
            & $UiOut
        }
        exit $LASTEXITCODE
    }
} finally {
    Pop-Location
}
