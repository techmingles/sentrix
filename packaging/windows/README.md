# Windows packaging

Install and uninstall scripts for a per-user Sentinel deployment.

## Install (current user)

1. Build the release binary: `cargo build --release`.
2. From an elevated PowerShell only if you must write under Program Files:

   ```powershell
   .\Install-Sentinel.ps1 -BinaryPath ..\..\target\release\sentinel.exe
   ```

3. Set Telegram secrets only as user environment variables when notifications
   are wanted (`SENTINEL_TELEGRAM_BOT_TOKEN`, `SENTINEL_TELEGRAM_CHAT_ID`).
   The scripts never store secrets on disk.

## What the installer does

- Copies `sentinel.exe` to `%ProgramFiles%\Sentinel`.
- Creates `%ProgramData%\Sentinel` (database, `reports\`, advisory cache) with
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

## Uninstall

```powershell
.\Uninstall-Sentinel.ps1              # keeps %ProgramData%\Sentinel history
.\Uninstall-Sentinel.ps1 -RemoveData  # also deletes retained data
```

## Privileges and telemetry

- Runs unprivileged. Process, software, interface, socket, firewall rule, and
  Defender-status telemetry are readable by a standard user.
- The Security event log collector (AUTH-001/AUTH-002) needs administrator
  rights or membership in *Event Log Readers*; without it the collector reports
  `permission_required` instead of an empty success.
- Firewall rule enumeration parses English `netsh advfirewall` output; other
  locales currently report `rules_complete = false` with an explicit error.
