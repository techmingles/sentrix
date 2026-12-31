<#
.SYNOPSIS
    Installs Sentinel on Windows for monitoring under the current user.

.DESCRIPTION
    Copies the release sentinel.exe into %ProgramFiles%\Sentinel, creates the
    data directory %ProgramData%\Sentinel with restrictive inheritance, copies
    an example configuration beside it, and registers a visible Task Scheduler
    entry ("SentinelMonitor") that runs `sentinel run` at logon.

    Sentinel has no Windows SCM service entry point in this release, so a
    scheduled task under the installing user is the supported unprivileged
    startup mechanism. Nothing is hidden: the task name, action, and config path
    are printed during install and remain inspectable in Task Scheduler.

    Telegram secrets stay in user environment variables (set them separately);
    this script never writes tokens or chat IDs to disk.

.PARAMETER BinaryPath
    Path to the built sentinel.exe to install.

.PARAMETER InstallDir
    Optional install directory. Defaults to %ProgramFiles%\Sentinel when
    elevated, or %LOCALAPPDATA%\Programs\Sentinel for a standard user.

.PARAMETER DataDir
    Optional data directory. Defaults to %ProgramData%\Sentinel when elevated,
    or %LOCALAPPDATA%\Sentinel for a standard user.

.EXAMPLE
    .\Install-Sentinel.ps1 -BinaryPath C:\build\sentinel.exe
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$BinaryPath,

    [string]$InstallDir,

    [string]$DataDir
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $BinaryPath)) {
    throw "Binary not found: $BinaryPath"
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $InstallDir) {
    if ($isAdmin) {
        $InstallDir = Join-Path $env:ProgramFiles 'Sentinel'
    } else {
        $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\Sentinel'
    }
}
if (-not $DataDir) {
    if ($isAdmin) {
        $DataDir = Join-Path $env:ProgramData 'Sentinel'
    } else {
        $DataDir = Join-Path $env:LOCALAPPDATA 'Sentinel'
    }
}

$installDir = $InstallDir
$dataDir = $DataDir

New-Item -ItemType Directory -Force -Path $installDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $dataDir 'reports') | Out-Null

# Stop an existing instance before replacing the binary (in-place upgrade).
$existingTask = Get-ScheduledTask -TaskName 'SentinelMonitor' -ErrorAction SilentlyContinue
if ($existingTask) {
    $existingTask | Stop-ScheduledTask -ErrorAction SilentlyContinue
}

Copy-Item -LiteralPath $BinaryPath -Destination (Join-Path $installDir 'sentinel.exe') -Force

# Restrict the data directory to Administrators and the installing user.
$acl = Get-Acl $dataDir
$acl.SetAccessRuleProtection($true, $false)
$inheritance = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
    [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
$administrators = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
foreach ($identity in @($administrators, $currentUser)) {
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $identity, 'FullControl', $inheritance,
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow)
    $acl.AddAccessRule($rule)
}
Set-Acl -Path $dataDir -AclObject $acl

$configPath = Join-Path $dataDir 'sentinel.toml'
if (-not (Test-Path -LiteralPath $configPath)) {
    @"
[general]
device_name = "$env:COMPUTERNAME"
database_path = "$($dataDir.Replace('\', '\\'))\\sentinel.sqlite3"

[dashboard]
enabled = true

[telegram]
enabled = false
"@ | Set-Content -LiteralPath $configPath -Encoding utf8
}

$action = New-ScheduledTaskAction -Execute (Join-Path $installDir 'sentinel.exe') `
    -Argument "run --config `"$configPath`""
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName 'SentinelMonitor' -Action $action -Trigger $trigger `
    -Settings $settings -Description 'Sentinel local security monitoring (read-only)' -Force | Out-Null

Write-Host "Installed Sentinel:"
Write-Host "  Scope  : $(if ($isAdmin) { 'all users (elevated)' } else { 'current user (per-user)' })"
Write-Host "  Binary : $installDir\sentinel.exe"
Write-Host "  Data   : $dataDir (retained on uninstall unless requested)"
Write-Host "  Config : $configPath"
Write-Host "  Startup: Task Scheduler entry 'SentinelMonitor' at logon"
Write-Host "Telegram secrets remain user environment variables (SENTINEL_TELEGRAM_BOT_TOKEN / SENTINEL_TELEGRAM_CHAT_ID); they are never written by this script."
