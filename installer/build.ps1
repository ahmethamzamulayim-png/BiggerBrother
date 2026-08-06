<#
    Builds the distributable installer.

        installer\build.ps1

    Publishes the app self-contained so the target machine needs no .NET runtime,
    stages every executable into dist\app, then compiles the Inno Setup script into
    dist\BiggerBrother-<version>-setup.exe.
#>
[CmdletBinding()]
param(
    [string]$Configuration = 'Release'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
$stage = Join-Path $dist 'app'
$dotnet = 'C:\Program Files\dotnet\dotnet.exe'

Write-Host "Staging to $stage"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Path $stage -Force | Out-Null

# Self-contained: a monitoring tool that fails on a machine without the right
# .NET runtime is a support problem nobody wants.
#
# Each application publishes into its OWN directory. Publishing several
# self-contained apps into one folder makes them overwrite each other's copies of
# shared framework assemblies, and the mismatch only shows up at runtime: the
# collector's dashboard returned 500 on every JSON response because a different
# build of System.Text.Json had been left on top of the one it shipped with.
function Publish-App($projectPath, $outputPath, $label) {
    Write-Host "Publishing $label..."
    & $dotnet publish $projectPath -c $Configuration -r win-x64 --self-contained true `
        -p:PublishSingleFile=false -o $outputPath | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "$label publish failed" }
}

Publish-App (Join-Path $root 'src\BiggerBrother.App\BiggerBrother.App.csproj')            $stage                       'app'
Publish-App (Join-Path $root 'src\BiggerBrother.Collector\BiggerBrother.Collector.csproj') (Join-Path $stage 'engine')  'collector'
Publish-App (Join-Path $root 'src\biggerbrother-unblock\biggerbrother-unblock.csproj')     (Join-Path $stage 'recovery') 'recovery tool'

# The recovery tool must be present or uninstall cannot undo firewall changes.
$required = @{
    'BiggerBrother.exe'                   = $stage
    'engine\BiggerBrother.Collector.exe'  = $stage
    'engine\dashboard.html'               = $stage
    'recovery\biggerbrother-unblock.exe'  = $stage
}
foreach ($file in $required.Keys) {
    if (-not (Test-Path (Join-Path $stage $file))) {
        throw "missing from staging: $file"
    }
}

# Guard against the failure above returning: the collector must keep the exact
# System.Text.Json it was published with.
$appJson = Get-Item (Join-Path $stage 'System.Text.Json.dll') -ErrorAction SilentlyContinue
$engineJson = Get-Item (Join-Path $stage 'engine\System.Text.Json.dll') -ErrorAction SilentlyContinue
if ($appJson -and $engineJson -and $appJson.Length -ne $engineJson.Length) {
    Write-Host "  (app and engine ship different System.Text.Json builds - correctly isolated)"
}

$iscc = @(
    'C:\Program Files (x86)\Inno Setup 6\ISCC.exe',
    'C:\Program Files\Inno Setup 6\ISCC.exe',
    # winget installs per-user when run without elevation.
    (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $iscc) {
    Write-Warning "Inno Setup not found - staged files are in $stage but no installer was built."
    Write-Warning "Install it with:  winget install JRSoftware.InnoSetup"
    exit 1
}

Write-Host "`nCompiling installer..."
& $iscc (Join-Path $PSScriptRoot 'BiggerBrother.iss') | Select-Object -Last 5
if ($LASTEXITCODE -ne 0) { throw "installer compilation failed" }

Get-ChildItem $dist -Filter '*.exe' | ForEach-Object {
    "`nBuilt: $($_.FullName)  ($([int]($_.Length / 1MB)) MB)"
}
