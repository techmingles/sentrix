<#
.SYNOPSIS
    Removes the Sentinel binary and its startup task from Windows.

.DESCRIPTION
    Removes the 'SentinelMonitor' scheduled task and %ProgramFiles%\Sentinel.
    Retained data under %ProgramData%\Sentinel (SQLite database, reports,
    advisory cache) is preserved by default so uninstall never destroys scan
    history. Pass -RemoveData to delete it explicitly.

.EXAMPLE
    .\Uninstall-Sentinel.ps1
    .\Uninstall-Sentinel.ps1 -RemoveData
#>

[CmdletBinding()]
param(
    [switch]$RemoveData
)

$ErrorActionPreference = 'Stop'

$task = Get-ScheduledTask -TaskName 'SentinelMonitor' -ErrorAction SilentlyContinue
if ($task) {
    $task | Stop-ScheduledTask -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName 'SentinelMonitor' -Confirm:$false
    Write-Host "Removed startup task 'SentinelMonitor'."
}

$installDir = Join-Path $env:ProgramFiles 'Sentinel'
if (Test-Path -LiteralPath $installDir) {
    Remove-Item -LiteralPath $installDir -Recurse -Force
    Write-Host "Removed $installDir"
}

$dataDir = Join-Path $env:ProgramData 'Sentinel'
if ($RemoveData) {
    if (Test-Path -LiteralPath $dataDir) {
        Remove-Item -LiteralPath $dataDir -Recurse -Force
    }
    Write-Host "Removed retained data at $dataDir."
} else {
    Write-Host "Retained data at $dataDir (rerun with -RemoveData to delete it)."
}
