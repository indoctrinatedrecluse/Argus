<#
.SYNOPSIS
    Render the official ARGUS app icon (Blood crimson iris + cyber-cyan forensic eye/shield
    on dark obsidian rounded square) as a crisp 512x512 PNG and multi-resolution Windows .ico.
#>
[CmdletBinding()]
param(
    [string]$OutPng = "",
    [string]$OutIco = ""
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing

$RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not $OutPng) { $OutPng = Join-Path $RepoRoot "assets\argus.png" }
if (-not $OutIco) { $OutIco = Join-Path $RepoRoot "assets\argus.ico" }

$assetsDir = Split-Path -Parent $OutPng
if (-not (Test-Path -LiteralPath $assetsDir)) {
    New-Item -ItemType Directory -Force -Path $assetsDir | Out-Null
}

function New-RoundedRectPath([float]$x, [float]$y, [float]$w, [float]$h, [float]$r) {
    $gp = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $r * 2
    $gp.AddArc($x, $y, $d, $d, 180, 90)
    $gp.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $gp.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $gp.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $gp.CloseFigure()
    return $gp
}

$S = 512
$bmp = New-Object System.Drawing.Bitmap($S, $S, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
$g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
$g.Clear([System.Drawing.Color]::Transparent)

$cx = 256.0
$cy = 256.0

# 1. Rounded obsidian base squircle with subtle top-to-bottom depth gradient
$bgPath = New-RoundedRectPath 16 16 480 480 104
$bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
    [System.Drawing.PointF]::new(0, 16),
    [System.Drawing.PointF]::new(0, 496),
    [System.Drawing.Color]::FromArgb(255, 16, 24, 40),
    [System.Drawing.Color]::FromArgb(255, 6, 10, 18)
)
$g.FillPath($bgBrush, $bgPath)

# Subtle outer Blood-crimson + cyan dual rim glow
$rimPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(150, 220, 38, 56), 6.0)
$g.DrawPath($rimPen, $bgPath)

# 2. Inner soft crimson ambient glow behind the eye core
$glowPath = New-Object System.Drawing.Drawing2D.GraphicsPath
$glowPath.AddEllipse($cx - 170, $cy - 170, 340, 340)
$glowBrush = New-Object System.Drawing.Drawing2D.PathGradientBrush($glowPath)
$glowBrush.CenterColor = [System.Drawing.Color]::FromArgb(115, 220, 38, 56)
$glowBrush.SurroundColors = @([System.Drawing.Color]::FromArgb(0, 220, 38, 56))
$g.FillPath($glowBrush, $glowPath)

# 3. Outer subtle cyber-forensics radar ring + cardinal packet nodes
$radarPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(85, 45, 212, 245), 4.0)
$g.DrawEllipse($radarPen, $cx - 208, $cy - 208, 416, 416)

$nodeBrushCyan = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 45, 212, 245))
$nodeBrushRed  = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 244, 63, 94))
$nodeCoords = @(
    @($cx, ($cy + 208), $false),
    @(($cx - 208), $cy, $true),
    @(($cx + 208), $cy, $true)
)
foreach ($nc in $nodeCoords) {
    $nx = [float]$nc[0]; $ny = [float]$nc[1]; $isRed = [bool]$nc[2]
    $g.FillEllipse($(if ($isRed) { $nodeBrushRed } else { $nodeBrushCyan }), $nx - 10, $ny - 10, 20, 20)
}

# 4. Crisp stylized ARGUS eye silhouette (bold almond contour in cyber-cyan)
$eyePath = New-Object System.Drawing.Drawing2D.GraphicsPath
$eyePath.AddBezier(
    [System.Drawing.PointF]::new(76, $cy),
    [System.Drawing.PointF]::new(152, 122),
    [System.Drawing.PointF]::new(360, 122),
    [System.Drawing.PointF]::new(436, $cy)
)
$eyePath.AddBezier(
    [System.Drawing.PointF]::new(436, $cy),
    [System.Drawing.PointF]::new(360, 390),
    [System.Drawing.PointF]::new(152, 390),
    [System.Drawing.PointF]::new(76, $cy)
)
$eyePath.CloseFigure()

$eyeFill = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
    [System.Drawing.PointF]::new(76, 150),
    [System.Drawing.PointF]::new(436, 362),
    [System.Drawing.Color]::FromArgb(245, 10, 20, 34),
    [System.Drawing.Color]::FromArgb(245, 24, 10, 18)
)
$g.FillPath($eyeFill, $eyePath)

# 5. Blood-crimson iris clipped cleanly inside the eye contour
$savedState = $g.Save()
$g.SetClip($eyePath)
$irisOuter = New-Object System.Drawing.Drawing2D.GraphicsPath
$irisOuter.AddEllipse($cx - 88, $cy - 88, 176, 176)
$irisBrush = New-Object System.Drawing.Drawing2D.PathGradientBrush($irisOuter)
$irisBrush.CenterColor = [System.Drawing.Color]::FromArgb(255, 255, 58, 76)
$irisBrush.SurroundColors = @([System.Drawing.Color]::FromArgb(255, 132, 10, 26))
$g.FillPath($irisBrush, $irisOuter)

$irisRim = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 255, 92, 108), 5.0)
$g.DrawEllipse($irisRim, $cx - 88, $cy - 88, 176, 176)

# Inner stylized geometric blood-drop / diamond core pupil
$pupilPath = New-Object System.Drawing.Drawing2D.GraphicsPath
$pupilPath.AddPolygon([System.Drawing.PointF[]]@(
    [System.Drawing.PointF]::new($cx, $cy - 52),
    [System.Drawing.PointF]::new($cx + 34, $cy),
    [System.Drawing.PointF]::new($cx, $cy + 52),
    [System.Drawing.PointF]::new($cx - 34, $cy)
))
$pupilBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 9, 9, 16))
$g.FillPath($pupilBrush, $pupilPath)
$pupilRim = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(230, 255, 128, 138), 3.0)
$g.DrawPath($pupilRim, $pupilPath)

# Subtle crisp white specular glint
$glintBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(235, 255, 244, 246))
$g.FillEllipse($glintBrush, $cx - 46, $cy - 48, 24, 24)
$g.Restore($savedState)

$eyeGlowPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(85, 45, 212, 245), 22.0)
$eyeGlowPen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
$g.DrawPath($eyeGlowPen, $eyePath)

$eyePen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 45, 212, 245), 11.0)
$eyePen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
$g.DrawPath($eyePen, $eyePath)

# 6. Top-edge Blood-crimson droplet cleanly centered on apex of radar ring
$dropPath = New-Object System.Drawing.Drawing2D.GraphicsPath
$dropPath.AddBezier(
    [System.Drawing.PointF]::new($cx, 38),
    [System.Drawing.PointF]::new($cx + 26, 76),
    [System.Drawing.PointF]::new($cx + 26, 108),
    [System.Drawing.PointF]::new($cx, 110)
)
$dropPath.AddBezier(
    [System.Drawing.PointF]::new($cx, 110),
    [System.Drawing.PointF]::new($cx - 26, 108),
    [System.Drawing.PointF]::new($cx - 26, 76),
    [System.Drawing.PointF]::new($cx, 38)
)
$dropPath.CloseFigure()
$dropBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 232, 28, 48))
$g.FillPath($dropBrush, $dropPath)
$dropRim = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(220, 255, 116, 130), 2.5)
$g.DrawPath($dropRim, $dropPath)

$g.Dispose()
$bmp.Save($OutPng, [System.Drawing.Imaging.ImageFormat]::Png)
$bmp.Dispose()

Write-Host "Rendered PNG: $OutPng ($((Get-Item -LiteralPath $OutPng).Length) bytes)"

& (Join-Path $PSScriptRoot "png_to_ico.ps1") -InputPng $OutPng -OutputIco $OutIco
