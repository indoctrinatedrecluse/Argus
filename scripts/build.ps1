<#
.SYNOPSIS
    Check, lint, test, build (and optionally run) the ARGUS workspace.

.DESCRIPTION
    Supports both PowerShell-style switches (-Run, -SkipTests) and
    double-dash flags (--run, --skip-tests). Optionally pass a capture file
    path (.pcap/.pcapng) to forward to argus_ui.exe when running.

.EXAMPLE
    .\scripts\build.ps1
    .\scripts\build.ps1 -run
    .\scripts\build.ps1 -run --skip-tests
    .\scripts\build.ps1 -Run -SkipTests path\to\capture.pcapng
#>
[CmdletBinding()]
param(
    [Alias("r")]
    [switch]$Run,

    [Alias("skip-tests")]
    [switch]$SkipTests,

    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$ErrorActionPreference = "Stop"

# Parse optional GNU-style flags and optional capture path from remaining args.
$CapturePath = ""
if ($ExtraArgs) {
    foreach ($arg in $ExtraArgs) {
        switch ($arg) {
            "--skip-tests" { $SkipTests = $true }
            "-skip-tests"  { $SkipTests = $true }
            "--run"        { $Run = $true }
            "-run"         { $Run = $true }
            "-h" {
                Get-Help $PSCommandPath
                exit 0
            }
            "--help" {
                Get-Help $PSCommandPath
                exit 0
            }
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

# Locate blood.exe (PATH -> process BloodPATH -> user BloodPATH -> default).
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

# Ensure clang is on PATH for native builds.
function Ensure-ClangOnPath {
    if (Get-Command clang -ErrorAction SilentlyContinue) { return }
    $llvmBin = "C:\Program Files\LLVM\bin"
    if (Test-Path -LiteralPath (Join-Path $llvmBin "clang.exe")) {
        $env:PATH = "$llvmBin;$env:PATH"
        return
    }
    throw "Could not locate clang.exe (Clang 16+ is required for native builds)."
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

Write-Host "ARGUS build (root: $RepoRoot)" -ForegroundColor DarkGray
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

    Invoke-Step "blood build argus_cli" { & $Blood build argus_cli.main -o $CliOut }
    Invoke-Step "blood build argus_ui"  { & $Blood build argus_ui.main -o $UiOut }

    Write-Host "Build complete:" -ForegroundColor Green
    Write-Host "  CLI: $CliOut"
    Write-Host "  UI:  $UiOut"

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
