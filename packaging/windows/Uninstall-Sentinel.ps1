<#
.SYNOPSIS
    Removes the Sentinel binary and its startup task from Windows.

.DESCRIPTION
    Removes the 'SentinelMonitor' scheduled task and the installed Sentinel
    binary directory (%ProgramFiles%\Sentinel for an elevated install, or
    %LOCALAPPDATA%\Programs\Sentinel for a per-user install). Retained data
    under %ProgramData%\Sentinel or %LOCALAPPDATA%\Sentinel (SQLite database,
    reports, advisory cache) is preserved by default so uninstall never
    destroys scan history. Pass -RemoveData to delete it explicitly.

.PARAMETER RemoveData
    Also delete retained Sentinel data.

.PARAMETER InstallDir
    Optional explicit install directory to remove.

.PARAMETER DataDir
    Optional explicit data directory to inspect/remove.

.EXAMPLE
    .\Uninstall-Sentinel.ps1
    .\Uninstall-Sentinel.ps1 -RemoveData
#>

[CmdletBinding()]
param(
    [switch]$RemoveData,

    [string]$InstallDir,

    [string]$DataDir
)

$ErrorActionPreference = 'Stop'

$task = Get-ScheduledTask -TaskName 'SentinelMonitor' -ErrorAction SilentlyContinue
if ($task) {
    $task | Stop-ScheduledTask -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName 'SentinelMonitor' -Confirm:$false
    Write-Host "Removed startup task 'SentinelMonitor'."
}

$installCandidates = @()
if ($InstallDir) {
    $installCandidates += $InstallDir
} else {
    $installCandidates += (Join-Path $env:ProgramFiles 'Sentinel')
    $installCandidates += (Join-Path $env:LOCALAPPDATA 'Programs\Sentinel')
}
$removedAny = $false
foreach ($candidate in $installCandidates) {
    if (Test-Path -LiteralPath $candidate) {
        Remove-Item -LiteralPath $candidate -Recurse -Force
        Write-Host "Removed $candidate"
        $removedAny = $true
    }
}
if (-not $removedAny) {
    Write-Host 'No Sentinel install directory found.'
}

$dataCandidates = @()
if ($DataDir) {
    $dataCandidates += $DataDir
} else {
    $dataCandidates += (Join-Path $env:ProgramData 'Sentinel')
    $dataCandidates += (Join-Path $env:LOCALAPPDATA 'Sentinel')
}
$dataFound = @($dataCandidates | Where-Object { Test-Path -LiteralPath $_ })
if ($RemoveData) {
    foreach ($candidate in $dataFound) {
        Remove-Item -LiteralPath $candidate -Recurse -Force
        Write-Host "Removed retained data at $candidate."
    }
    if ($dataFound.Count -eq 0) {
        Write-Host 'No retained Sentinel data directory found.'
    }
} elseif ($dataFound.Count -gt 0) {
    foreach ($candidate in $dataFound) {
        Write-Host "Retained data at $candidate (rerun with -RemoveData to delete it)."
    }
} else {
    Write-Host 'No retained Sentinel data directory found.'
}
