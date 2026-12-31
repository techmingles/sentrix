# Sentinel user guide

Sentinel is a local-first, read-only endpoint security monitor for Ubuntu and
Windows. It collects host inventory, listening sockets, security telemetry,
and installed software; stores observations and findings in local SQLite; and
reports through standalone HTML files, an optional Telegram bot, and a
read-only dashboard on `127.0.0.1:8787`.

> Sentinel is a monitoring aid, not an endpoint detection and response (EDR)
> replacement and not proof of compromise. It never blocks, kills, quarantines,
> or changes system configuration.

## Requirements

- Windows 10 (21H2+) or Windows 11, x86_64.
- Ubuntu 22.04 LTS or 24.04 LTS, x86_64.
- No administrator/root privileges are required for core monitoring, the
  dashboard, storage, reports, or Telegram delivery. Optional elevated sources
  are documented in [SUPPORTED_TELEMETRY.md](SUPPORTED_TELEMETRY.md).

## Install

### Windows

Build with `cargo build --release`, then in PowerShell:

```powershell
.\packaging\windows\Install-Sentinel.ps1 -BinaryPath .\target\release\sentinel.exe
```

When run from an elevated PowerShell, the installer copies `sentinel.exe` to
`%ProgramFiles%\Sentinel` and creates `%ProgramData%\Sentinel` with restricted
ACLs. When run as a standard user, it uses `%LOCALAPPDATA%\Programs\Sentinel`
and `%LOCALAPPDATA%\Sentinel` instead. In both cases it writes a starter
configuration if none exists and registers a visible logon task named
`SentinelMonitor`. It does not install a hidden service or store Telegram
secrets.

### Ubuntu

Build with `cargo build --release`, then as root:

```sh
sudo ./packaging/ubuntu/install.sh ./target/release/sentinel
```

The installer creates the unprivileged `sentinel` system user, installs a
hardened systemd unit, writes `/etc/sentinel/sentinel.toml` if absent, and
stores state under `/var/lib/sentinel`.

Foreground development and troubleshooting can use `cargo run -- run`.

## Upgrade

- **Windows:** stop the `SentinelMonitor` task, rerun
  `Install-Sentinel.ps1 -BinaryPath <new binary>`, and start the task again.
  Existing configuration and `%ProgramData%\Sentinel` data are preserved.
- **Ubuntu:** rerun `sudo ./packaging/ubuntu/install.sh <new binary>`. The
  installer replaces the binary and unit and restarts the service; existing
  configuration under `/etc/sentinel` and data under `/var/lib/sentinel` are
  preserved.
- Database migrations run automatically and idempotently on startup.

## Uninstall

Uninstall never destroys scan history unless you ask it to.

```powershell
.\packaging\windows\Uninstall-Sentinel.ps1              # keeps %ProgramData%\Sentinel
.\packaging\windows\Uninstall-Sentinel.ps1 -RemoveData  # deletes retained data
```

```sh
sudo ./packaging/ubuntu/uninstall.sh                 # keeps /var/lib/sentinel
sudo ./packaging/ubuntu/uninstall.sh --remove-data   # deletes retained data
```

## Configuration

Configuration is TOML with strict validation (unknown keys are rejected).
Sentinel loads configuration in this order:

1. `--config <PATH>`
2. `SENTINEL_CONFIG` environment variable
3. `config/sentinel.toml` if present
4. Built-in defaults

Start from `config/config.example.toml`. See
[CONFIGURATION.md](CONFIGURATION.md) for every field and validation rule.

Never put bot tokens or chat IDs in configuration files. Telegram credentials
are read only from `SENTINEL_TELEGRAM_BOT_TOKEN` and
`SENTINEL_TELEGRAM_CHAT_ID`. Optional vulnerability advisory feeds come from
`SENTINEL_ADVISORY_FEED_PATH` (local JSON) or `SENTINEL_ADVISORY_FEED_URL`
(HTTPS only).

## Commands

```text
sentinel doctor                        Validate config, paths, and secret presence
sentinel inventory [--json]            Print a read-only host inventory
sentinel scan                          Run one full scan and print coverage/findings
sentinel report --kind <kind>          Generate a standalone HTML report
sentinel baseline create|list|...      Manage baselines and suppressions
sentinel cleanup [--dry-run]           Apply retention cleanup
sentinel run                           Run the foreground monitoring runtime
sentinel version                       Print version and build metadata
```

### Inspect health first

```sh
sentinel doctor
```

`doctor` reports configuration validity, target platform, database path
writability, the fixed loopback dashboard address, and Telegram readiness. It
never prints secret values.

### Scan and review coverage

```sh
sentinel scan
```

The output lists every collector, its coverage status (`success`, `partial`,
`permission_required`, `unsupported`, `failed`), item counts, errors, finding
lifecycle counts, and baseline creation state. Exit code `2` means the scan
failed with no usable coverage. Missing telemetry is never reported as clean.

The first successful socket/firewall scan creates an initial baseline rather
than raising attack alerts for pre-existing listeners and rules.

### Reports

```sh
sentinel report --kind full
sentinel report --kind manual --output ./report.html
sentinel report --kind incident --finding-id 3
```

Reports are self-contained HTML with inline CSS, strict CSP, no JavaScript, no
external resources, and no dashboard links. They redact URL-like strings from
untrusted telemetry and state coverage warnings explicitly. Existing report
files are never overwritten, and writes are atomic so an interrupted report
cannot leave a partial file. A redacted example is available at
`docs/samples/sample-report.html`.

### Baselines and suppressions

```sh
sentinel baseline list
sentinel baseline approve --kind socket --key "tcp|0.0.0.0:8080" --reason "expected dev listener"
sentinel baseline suppress --rule NET-002 --entity "tcp|0.0.0.0:8080" --reason "accepted window" --expires 24h
sentinel baseline unsuppress --rule NET-002 --entity "tcp|0.0.0.0:8080"
```

Approvals and suppressions require a reason, are recorded in the audit log,
and suppressions can expire. Suppression does not delete a finding.

### Retention

```sh
sentinel cleanup --dry-run
sentinel cleanup
```

Cleanup removes old observations, scan runs, resolved findings, delivered
outbox rows, and audit entries beyond `general.data_retention_days`. Unresolved
findings are preserved.

## Continuous runtime

```sh
sentinel run
```

The runtime opens SQLite, marks unfinished scans interrupted, starts the
loopback-only dashboard, and supervises:

- heartbeat updates;
- continuous port and process inventory loops (when enabled);
- full scans on the configured interval without overlap;
- Telegram outbox delivery with bounded retries and `retry_after` handling;
- reminders and hourly summaries (when Telegram is enabled);
- daily retention cleanup.

Stop with Ctrl+C (Windows/Linux) or SIGTERM (Ubuntu). Shutdown is graceful and
bounded; in-flight scans left behind are marked interrupted on next startup.

## Dashboard

When enabled, the read-only dashboard is served only at
`http://127.0.0.1:8787/`. The address and port are compile-time constants and
cannot be configured. It exposes overview, findings, network, software, scan
history, notification status, and settings pages plus bounded read-only JSON
endpoints. The host header is validated and state-changing HTTP methods are
rejected. Do not expose port 8787 through a tunnel, proxy, or firewall rule.

## Telegram notifications (optional)

1. Create a Telegram bot and obtain its token, and determine the destination
   chat ID.
2. Set environment variables for the service/user that runs Sentinel:
   - `SENTINEL_TELEGRAM_BOT_TOKEN`
   - `SENTINEL_TELEGRAM_CHAT_ID`
3. Set `[telegram] enabled = true` in configuration.
4. Run `sentinel doctor` to confirm credentials are present (shown as
   `present [REDACTED]`).

Alerts are sent for findings at or above `alerts.minimum_severity` (Medium,
High, or Critical) as plain text plus a standalone `.html` report attachment.
Telegram messages never contain dashboard URLs. Delivery is outbound HTTPS
only with timeouts, response-size caps, and bounded retries; undeliverable jobs
remain visible in the local notification status.

## More documentation

- [ADMIN_GUIDE.md](ADMIN_GUIDE.md) — permissions, service operation, data and secrets
- [TROUBLESHOOTING.md](TROUBLESHOOTING.md) — common failures and diagnostics
- [SUPPORTED_TELEMETRY.md](SUPPORTED_TELEMETRY.md) — telemetry matrix and known limitations
- [PRIVACY.md](PRIVACY.md) — what is collected, stored, and sent
- [CONFIGURATION.md](CONFIGURATION.md) — configuration reference
- [DETECTION_RULES.md](DETECTION_RULES.md) — rules and severity policy
