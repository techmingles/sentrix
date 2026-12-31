<#
.SYNOPSIS
    Builds a Sentinel release ZIP and checksum file for Windows x86_64.

.DESCRIPTION
    Runs `cargo build --release --locked`, stages the release binary,
    installer/uninstaller scripts, example configuration, and operator
    documentation, then writes:

      sentinel-<version>-windows-x86_64.zip
      SHA256SUMS.txt

    into the output directory (default: <repo>\dist).

.PARAMETER OutputDir
    Directory that receives the ZIP and checksum file.

.EXAMPLE
    .\Build-Release.ps1
    .\Build-Release.ps1 -OutputDir C:\build\dist
#>

[CmdletBinding()]
param(
    [string]$OutputDir
)

$ErrorActionPreference = 'Stop'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = (Resolve-Path (Join-Path $scriptDir '..\..')).Path
if (-not $OutputDir) {
    $OutputDir = Join-Path $repoRoot 'dist'
}

$cargoToml = Get-Content -LiteralPath (Join-Path $repoRoot 'Cargo.toml') -Raw
if ($cargoToml -notmatch '(?m)^version\s*=\s*"([^"]+)"') {
    throw 'Could not determine package version from Cargo.toml'
}
$version = $Matches[1]

Push-Location $repoRoot
try {
    & cargo build --release --locked
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build --release --locked failed with exit code $LASTEXITCODE"
    }
} finally {
    Pop-Location
}

$stage = Join-Path ([System.IO.Path]::GetTempPath()) ("sentinel-release-" + [System.Guid]::NewGuid().ToString('N'))
$pkgName = "sentinel-$version"
$pkgDir = Join-Path $stage $pkgName
New-Item -ItemType Directory -Force -Path (Join-Path $pkgDir 'packaging\windows') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $pkgDir 'config') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $pkgDir 'docs\samples') | Out-Null

try {
    Copy-Item -LiteralPath (Join-Path $repoRoot 'target\release\sentinel.exe') -Destination (Join-Path $pkgDir 'sentinel.exe')
    Copy-Item -LiteralPath (Join-Path $scriptDir 'Install-Sentinel.ps1') -Destination (Join-Path $pkgDir 'packaging\windows\Install-Sentinel.ps1')
    Copy-Item -LiteralPath (Join-Path $scriptDir 'Uninstall-Sentinel.ps1') -Destination (Join-Path $pkgDir 'packaging\windows\Uninstall-Sentinel.ps1')
    Copy-Item -LiteralPath (Join-Path $scriptDir 'README.md') -Destination (Join-Path $pkgDir 'packaging\windows\README.md')
    Copy-Item -LiteralPath (Join-Path $repoRoot 'config\config.example.toml') -Destination (Join-Path $pkgDir 'config\config.example.toml')
    foreach ($doc in @('USER_GUIDE.md', 'ADMIN_GUIDE.md', 'TROUBLESHOOTING.md', 'SUPPORTED_TELEMETRY.md', 'PRIVACY.md', 'RELEASE_NOTES.md')) {
        $docPath = Join-Path $repoRoot "docs\$doc"
        if (Test-Path -LiteralPath $docPath) {
            Copy-Item -LiteralPath $docPath -Destination (Join-Path $pkgDir "docs\$doc")
        }
    }
    $samplePath = Join-Path $repoRoot 'docs\samples\sample-report.html'
    if (Test-Path -LiteralPath $samplePath) {
        Copy-Item -LiteralPath $samplePath -Destination (Join-Path $pkgDir 'docs\samples\sample-report.html')
    }

    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
    $archiveName = "sentinel-$version-windows-x86_64.zip"
    $archivePath = Join-Path $OutputDir $archiveName
    if (Test-Path -LiteralPath $archivePath) {
        Remove-Item -LiteralPath $archivePath -Force
    }
    Compress-Archive -Path $pkgDir -DestinationPath $archivePath -CompressionLevel Optimal

    $hash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $checksumPath = Join-Path $OutputDir 'SHA256SUMS.txt'
    "$hash  $archiveName" | Set-Content -LiteralPath $checksumPath -Encoding ascii
    Write-Host "Built $archivePath"
    Write-Host "Checksums: $checksumPath"
} finally {
    if (Test-Path -LiteralPath $stage) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}
