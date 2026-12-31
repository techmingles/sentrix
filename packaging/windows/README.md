# Windows packaging

Install and uninstall scripts for a per-user Sentinel deployment.

## Install (current user)

1. Build the release binary: `cargo build --release`.
2. Install (a standard PowerShell installs per-user; run elevated only if you
   want the all-users Program Files location):

   ```powershell
   .\Install-Sentinel.ps1 -BinaryPath ..\..\target\release\sentinel.exe
   ```

   Default paths:
   - elevated: `%ProgramFiles%\Sentinel` and `%ProgramData%\Sentinel`
   - standard user: `%LOCALAPPDATA%\Programs\Sentinel` and `%LOCALAPPDATA%\Sentinel`

   Override with `-InstallDir` and `-DataDir` if needed.
3. Set Telegram secrets only as user environment variables when notifications
   are wanted (`SENTINEL_TELEGRAM_BOT_TOKEN`, `SENTINEL_TELEGRAM_CHAT_ID`).
   The scripts never store secrets on disk.

## What the installer does

- Copies `sentinel.exe` to the install directory.
- Creates the data directory (database, `reports\`, advisory cache) with
  inheritance disabled and access limited to Administrators and the installing
  user.
- Writes a starter `sentinel.toml` if none exists.
- Registers the visible Task Scheduler entry `SentinelMonitor`, which runs
  `sentinel run --config <path>` at logon with bounded restart settings.

## What it deliberately does not do

- It does not create a Windows SCM service: this release has no service entry
  point, and Sentinel must not masquerade as a system service without one.
- It does not open firewall rules, add remote listeners, or register hidden
  persistence. The dashboard stays bound to `127.0.0.1:8787` regardless.

## Upgrade

Rerun the installer with the new release binary:

```powershell
.\Install-Sentinel.ps1 -BinaryPath ..\..\target\release\sentinel.exe
```

The installer stops an existing `SentinelMonitor` task, replaces
`sentinel.exe` in the same install directory, and re-registers the task.
Existing configuration (`sentinel.toml` in the data directory) and data (SQLite
database, `reports\`, advisory cache) are preserved. Database migrations run
automatically on startup. See [User guide](../../docs/USER_GUIDE.md).

## Release build and checksums

From PowerShell on a Windows x86_64 host with a stable Rust toolchain:

```powershell
.\Build-Release.ps1            # writes ..\..\dist\sentinel-<version>-windows-x86_64.zip + SHA256SUMS.txt
```

The archive contains `sentinel.exe`, these packaging files, the example
configuration, operator documentation, and the redacted sample report. Verify
a transferred archive with:

```powershell
Get-FileHash .\sentinel-<version>-windows-x86_64.zip -Algorithm SHA256
```

and compare against `SHA256SUMS.txt`. Binaries are not code-signed in this
release.

## Uninstall

```powershell
.\Uninstall-Sentinel.ps1              # keeps %ProgramData%\Sentinel history
.\Uninstall-Sentinel.ps1 -RemoveData  # also deletes retained data
```

Uninstall stops and removes the `SentinelMonitor` task and the detected install
directory (`%ProgramFiles%\Sentinel` or `%LOCALAPPDATA%\Programs\Sentinel`),
and preserves retained data (`%ProgramData%\Sentinel` or
`%LOCALAPPDATA%\Sentinel`) unless `-RemoveData` is passed.

## Privileges and telemetry

- Runs unprivileged. Process, software, interface, socket, firewall rule, and
  Defender-status telemetry are readable by a standard user.
- The Security event log collector (AUTH-001/AUTH-002) needs administrator
  rights or membership in *Event Log Readers*; without it the collector reports
  `permission_required` instead of an empty success.
- Firewall rule enumeration parses English `netsh advfirewall` output; other
  locales currently report `rules_complete = false` with an explicit error.
