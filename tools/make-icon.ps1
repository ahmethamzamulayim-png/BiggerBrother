<#
    Generates src\BiggerBrother.App\app.ico from the same eye geometry as the
    logo, at every size Windows asks for.

        tools\make-icon.ps1

    Committed as a binary because <ApplicationIcon> needs a file at build time;
    re-run this to regenerate rather than editing the .ico by hand.
#>
[CmdletBinding()]
param(
    [string]$OutputPath
)

$ErrorActionPreference = 'Stop'

if (-not $OutputPath) {
    # $PSScriptRoot is not reliably populated in a param default under PS 5.1.
    $here = Split-Path -Parent $MyInvocation.MyCommand.Path
    $OutputPath = Join-Path (Split-Path -Parent $here) 'src\BiggerBrother.App\app.ico'
}
Add-Type -AssemblyName System.Drawing

$accent = [System.Drawing.Color]::FromArgb(0x4A, 0xDE, 0x80)
$tile   = [System.Drawing.Color]::FromArgb(0x0A, 0x0D, 0x13)
$edge   = [System.Drawing.Color]::FromArgb(0x23, 0x2C, 0x3D)

function New-EyeBitmap([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)

    $s = $size / 128.0

    # Dark rounded tile keeps the mark readable on any wallpaper.
    $r = [int](26 * $s)
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $r * 2
    $path.AddArc(0, 0, $d, $d, 180, 90)
    $path.AddArc($size - $d - 1, 0, $d, $d, 270, 90)
    $path.AddArc($size - $d - 1, $size - $d - 1, $d, $d, 0, 90)
    $path.AddArc(0, $size - $d - 1, $d, $d, 90, 90)
    $path.CloseFigure()

    $brushTile = New-Object System.Drawing.SolidBrush $tile
    $g.FillPath($brushTile, $path)
    if ($size -ge 32) {
        $penEdge = New-Object System.Drawing.Pen $edge, ([Math]::Max(1, 2 * $s))
        $g.DrawPath($penEdge, $path)
        $penEdge.Dispose()
    }

    $penEye = New-Object System.Drawing.Pen $accent, ([Math]::Max(1.4, 6 * $s))
    $penEye.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
    $brushEye = New-Object System.Drawing.SolidBrush $accent

    # Reticle ticks only where they will not turn to mush.
    if ($size -ge 48) {
        $penTick = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(170, $accent)), (4 * $s)
        $penTick.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
        $penTick.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
        $g.DrawLine($penTick, 64 * $s, 20 * $s, 64 * $s, 32 * $s)
        $g.DrawLine($penTick, 64 * $s, 96 * $s, 64 * $s, 108 * $s)
        $penTick.Dispose()
    }

    # Almond: two mirrored curves meeting at the corners.
    $eye = New-Object System.Drawing.Drawing2D.GraphicsPath
    $eye.AddBezier((22 * $s), (64 * $s), (44 * $s), (36 * $s), (84 * $s), (36 * $s), (106 * $s), (64 * $s))
    $eye.AddBezier((106 * $s), (64 * $s), (84 * $s), (92 * $s), (44 * $s), (92 * $s), (22 * $s), (64 * $s))
    $g.DrawPath($penEye, $eye)

    $faint = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(70, $accent))
    $g.FillEllipse($faint, (50 * $s), (50 * $s), (28 * $s), (28 * $s))
    $g.FillEllipse($brushEye, (56 * $s), (56 * $s), (16 * $s), (16 * $s))

    if ($size -ge 32) {
        $glint = New-Object System.Drawing.SolidBrush $tile
        $g.FillEllipse($glint, (66 * $s), (54 * $s), (6 * $s), (6 * $s))
        $glint.Dispose()
    }

    $eye.Dispose(); $path.Dispose()
    $penEye.Dispose(); $brushEye.Dispose(); $brushTile.Dispose(); $faint.Dispose()
    $g.Dispose()
    return $bmp
}

# Classic DIB entries below 256px and PNG only at 256.
#
# PNG-compressed entries are legal from Vista onward and Explorer reads them, but
# GDI+ (System.Drawing.Icon) does not decode them reliably — which matters because
# the toolchain and WinForms both go through GDI+.
function ConvertTo-Dib([System.Drawing.Bitmap]$bmp) {
    $w = $bmp.Width
    $h = $bmp.Height
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter $ms

    # BITMAPINFOHEADER; height is doubled to cover the (unused) AND mask.
    $bw.Write([UInt32]40)
    $bw.Write([Int32]$w)
    $bw.Write([Int32]($h * 2))
    $bw.Write([UInt16]1)
    $bw.Write([UInt16]32)
    $bw.Write([UInt32]0)          # BI_RGB
    $bw.Write([UInt32]($w * $h * 4))
    0..3 | ForEach-Object { $bw.Write([UInt32]0) }

    # Pixel data, bottom-up BGRA.
    for ($y = $h - 1; $y -ge 0; $y--) {
        for ($x = 0; $x -lt $w; $x++) {
            $c = $bmp.GetPixel($x, $y)
            $bw.Write([Byte]$c.B); $bw.Write([Byte]$c.G); $bw.Write([Byte]$c.R); $bw.Write([Byte]$c.A)
        }
    }

    # AND mask: zeroed, since the alpha channel already carries transparency.
    $maskRow = [Math]::Floor(($w + 31) / 32) * 4
    $blank = New-Object Byte[] ($maskRow * $h)
    $bw.Write($blank)

    $bw.Flush()
    $bytes = $ms.ToArray()
    $bw.Dispose(); $ms.Dispose()

    # Comma operator: PowerShell unrolls a returned array into the pipeline, which
    # turns Byte[] into a stream of individual bytes and loses the type.
    return , $bytes
}

$sizes = @(16, 24, 32, 48, 64, 128, 256)
$images = @()
foreach ($size in $sizes) {
    $bmp = New-EyeBitmap $size
    if ($size -ge 256) {
        $ms = New-Object System.IO.MemoryStream
        $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
        $bytes = $ms.ToArray()
        $ms.Dispose()
    }
    else {
        $bytes = ConvertTo-Dib $bmp
    }

    $images += , @{ Size = $size; Bytes = $bytes }
    $bmp.Dispose()
}

$out = New-Object System.IO.MemoryStream
$writer = New-Object System.IO.BinaryWriter $out

# ICONDIR
$writer.Write([UInt16]0)                 # reserved
$writer.Write([UInt16]1)                 # type: icon
$writer.Write([UInt16]$images.Count)

$offset = 6 + (16 * $images.Count)
foreach ($image in $images) {
    $dim = $image.Size
    if ($dim -ge 256) { $dim = 0 }       # 0 means 256 in the directory entry
    $writer.Write([Byte]$dim)            # width
    $writer.Write([Byte]$dim)            # height
    $writer.Write([Byte]0)               # palette size
    $writer.Write([Byte]0)               # reserved
    $writer.Write([UInt16]1)             # colour planes
    $writer.Write([UInt16]32)            # bits per pixel
    $writer.Write([UInt32]$image.Bytes.Length)
    $writer.Write([UInt32]$offset)
    $offset += $image.Bytes.Length
}

foreach ($image in $images) { $writer.Write($image.Bytes) }

$writer.Flush()
[System.IO.File]::WriteAllBytes($OutputPath, $out.ToArray())
$writer.Dispose(); $out.Dispose()

"Wrote $OutputPath ($([int]((Get-Item $OutputPath).Length / 1KB)) KB, sizes: $($sizes -join ', '))"
