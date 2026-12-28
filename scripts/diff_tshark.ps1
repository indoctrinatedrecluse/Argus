<#
.SYNOPSIS
    Optional differential check comparing ARGUS CLI counts against Wireshark's `tshark`.

.DESCRIPTION
    Gracefully skips (exit 0) if `tshark` is not installed. When present, compares
    total packet count, TCP count, UDP count, and DNS count on the given capture.

.EXAMPLE
    .\scripts\diff_tshark.ps1 .\fixtures\mixed_protocols.pcap
#>
[CmdletBinding()]
param(
    [string]$CapturePath = ""
)

$ErrorActionPreference = "Stop"

if (-not $CapturePath) {
    $CapturePath = Join-Path (Split-Path -Parent $PSScriptRoot) "fixtures\mixed_protocols.pcap"
}

$tshark = Get-Command tshark -ErrorAction SilentlyContinue
if (-not $tshark) {
    Write-Host "SKIP: tshark is not installed (optional differential check)." -ForegroundColor Yellow
    exit 0
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
$ArgusExe = Join-Path $RepoRoot "target\argus.exe"
if (-not (Test-Path -LiteralPath $ArgusExe)) {
    throw "argus.exe not found at $ArgusExe. Run .\scripts\build.ps1 first."
}
if (-not (Test-Path -LiteralPath $CapturePath)) {
    throw "Capture not found: $CapturePath"
}

Write-Host "Comparing ARGUS vs tshark on: $CapturePath" -ForegroundColor Cyan
$argusJson = & $ArgusExe $CapturePath
if ($LASTEXITCODE -ne 0) { throw "argus.exe failed with exit code $LASTEXITCODE" }
$rep = ($argusJson -join "`n") | ConvertFrom-Json

$aTotal = [int]$rep.capture.packet_count
$aTcp   = @($rep.packets | Where-Object { $_.transport_proto -eq "TCP" }).Count
$aUdp   = @($rep.packets | Where-Object { $_.transport_proto -eq "UDP" }).Count
$aDns   = @($rep.packets | Where-Object { $_.app_proto -eq "DNS" }).Count

$tTotal = @(& $tshark.Source -r $CapturePath -T fields -e frame.number).Count
$tTcp   = @(& $tshark.Source -r $CapturePath -Y "tcp" -T fields -e frame.number).Count
$tUdp   = @(& $tshark.Source -r $CapturePath -Y "udp" -T fields -e frame.number).Count
$tDns   = @(& $tshark.Source -r $CapturePath -Y "dns" -T fields -e frame.number).Count

$ok = $true
foreach ($row in @(
    @{ Name = "Total"; A = $aTotal; T = $tTotal },
    @{ Name = "TCP";   A = $aTcp;   T = $tTcp   },
    @{ Name = "UDP";   A = $aUdp;   T = $tUdp   },
    @{ Name = "DNS";   A = $aDns;   T = $tDns   }
)) {
    $status = if ($row.A -eq $row.T) { "MATCH" } else { $ok = $false; "DIFF" }
    Write-Host ("  {0,-6} ARGUS={1,-6} tshark={2,-6} [{3}]" -f $row.Name, $row.A, $row.T, $status)
}

if (-not $ok) {
    exit 1
}
Write-Host "Differential check passed." -ForegroundColor Green
