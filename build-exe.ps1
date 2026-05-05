param(
    [ValidateSet("x86", "x64", "anycpu")]
    [string]$Platform = "x86"
)

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$source = Join-Path $root "src\WifiInfo.cs"
$outDir = Join-Path $root "build"
$outFile = Join-Path $outDir "wifi-info.exe"

if (-not (Test-Path $source)) {
    throw "Source file not found: $source"
}

New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$csc = Join-Path $env:WINDIR "Microsoft.NET\Framework\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) {
    throw "C# compiler not found: $csc"
}

& $csc `
    /nologo `
    /target:exe `
    /platform:$Platform `
    /optimize+ `
    /out:$outFile `
    /reference:System.dll `
    /reference:System.Core.dll `
    $source

Write-Host "Built $outFile"
