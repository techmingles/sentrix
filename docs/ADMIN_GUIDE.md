# Sentinel administrator and permissions guide

This guide covers deployment, privileges, secrets, data locations, and
operational security for Sentinel. For installation steps see the
[user guide](USER_GUIDE.md) and the packaging READMEs.

## Security posture

- Sentinel is read-only. It has no code path to kill processes, block network
  traffic, edit firewall rules, quarantine files, install updates, or change OS
  settings.
- The dashboard is hard-coded to bind only `127.0.0.1:8787`. Configuration
  cannot change the bind address or port, and startup rejects non-loopback
  listeners.
- Telegram is outbound-only over HTTPS to the fixed `api.telegram.org` host.
  Redirects are disabled, timeouts are bounded (5 s connect, 20 s request),
  and response bodies are size-limited.
- Optional advisory feed fetches require HTTPS (or a local file path), disable
  redirects, and enforce size, timeout, and item-count limits.

## Privileges and least privilege

Run Sentinel as a standard user or a dedicated unprivileged service account.
Do not run it as root/Administrator by default.

| Capability | Windows | Ubuntu |
|---|---|---|
| OS, interfaces, processes, software | standard user | standard user |
| Listening sockets | standard user | standard user |
| Firewall profiles/rules | standard user | standard user |
| Critical services | standard user | standard user (presence-derived) |
| Auth events | Administrator or Event Log Readers | standard user, or `adm` group when `auth.log` is restricted |
| Defender status | standard user | unsupported (Windows-only) |
| Dashboard, storage, reports, scheduler | standard user | standard user |

Restricted sources degrade to explicit `permission_required`, `partial`,
`unsupported`, or `failed` coverage. Elevation is optional and only widens
specific telemetry; it is never required for storage, reporting, dashboard, or
Telegram delivery.

## Service operation

### Ubuntu (systemd)

The installer writes `/etc/systemd/system/sentinel.service`, running as the
dedicated `sentinel` user with a hardened unit: no capabilities, no new
privileges, `ProtectSystem=strict`, `ProtectHome=yes`, private `/tmp`, memory
write-execute denial, and write access limited to `/var/lib/sentinel`.

```sh
systemctl status sentinel
journalctl -u sentinel -n 200 --no-pager
sudo systemctl restart sentinel
```

Telegram secrets belong in a root-owned drop-in, never in the repository or
TOML:

```ini
# /etc/systemd/system/sentinel.service.d/telegram.conf  (root:sentinel, 0640)
[Service]
Environment="SENTINEL_TELEGRAM_BOT_TOKEN=..."
Environment="SENTINEL_TELEGRAM_CHAT_ID=..."
```

### Windows (Task Scheduler)

This release has no Windows SCM service entry point. The installer registers a
visible per-user logon task named `SentinelMonitor` with bounded restart
settings. Inspect it in Task Scheduler or with `Get-ScheduledTask
SentinelMonitor`. Telegram secrets remain user environment variables; the
installer never writes secrets to disk.

## Data locations, permissions, and retention

- **Windows:** `%ProgramData%\Sentinel` for an elevated install, or
  `%LOCALAPPDATA%\Sentinel` for a standard per-user install, with inheritance
  disabled and access limited to Administrators and the installing user. The
  database is `sentinel.sqlite3`; generated reports go under `reports\`; the
  advisory cache is `advisory-feed-cache.json`. The binary lives in
  `%ProgramFiles%\Sentinel` (elevated) or
  `%LOCALAPPDATA%\Programs\Sentinel` (per-user).
- **Ubuntu:** `/var/lib/sentinel` (mode 0750, owned by `sentinel:sentinel`),
  with reports under `/var/lib/sentinel/reports` and the advisory cache at
  `/var/lib/sentinel/advisory-feed-cache.json`. Configuration lives at
  `/etc/sentinel/sentinel.toml` (root:sentinel, 0640).
- SQLite uses foreign keys, a 5-second busy timeout, WAL journal mode, and
  atomic transactions for finding lifecycle and outbox writes. Timestamps are
  stored in UTC RFC 3339 format.
- Retention: observations, old scan runs, resolved findings, delivered outbox
  rows, and audit entries older than `general.data_retention_days` (default
  90) are pruned by the daily cleanup task or `sentinel cleanup`. Unresolved
  findings are preserved.

### Backup and restore

Stop the service, copy the SQLite database (and any matching `-wal`/`-shm`
files after a clean shutdown), configuration, and reports directory, then
restore them to the same or a fresh host. Run `sentinel doctor` after restore.
The database is local and unencrypted at rest beyond OS file permissions:
protect the host and data directory accordingly.

## Secret handling

- Telegram credentials are accepted only from
  `SENTINEL_TELEGRAM_BOT_TOKEN` and `SENTINEL_TELEGRAM_CHAT_ID`.
- TOML fields resembling secrets are rejected, and parse errors do not echo
  source lines or values.
- Secrets are wrapped in a redacted type whose `Debug`/`Display` render
  `[REDACTED]`. Logs, `doctor`, scan output, diagnostics, reports, Telegram
  text, and database rows omit secret values; error messages are sanitized and
  bounded.
- Do not place secrets in command-line arguments, scripts committed to source
  control, or shared configuration files. Rotate a token immediately if it may
  have been exposed.

## Network exposure and egress

- Local listener: `127.0.0.1:8787` only, when the dashboard is enabled.
- Outbound HTTPS: `api.telegram.org` only when Telegram is enabled, plus the
  operator-configured `SENTINEL_ADVISORY_FEED_URL` if set. No other network
  connection is made by Sentinel.
- No tunnels, reverse proxies, remote dashboard access, or telemetry uploads
  are supported.

## Verification after deployment

1. `sentinel doctor` returns `Result: OK` (or acceptable warnings).
2. `sentinel scan` reports expected collectors and explicit coverage; partial
   coverage is visible rather than silently empty.
3. Review the dashboard at `http://127.0.0.1:8787/` only from the local host.
4. Confirm `netstat`/`ss` shows no Sentinel listener other than loopback 8787.
5. If Telegram is enabled, verify an alert text + HTML attachment arrives and
   contains no dashboard link or credentials.
6. Confirm `sentinel version` matches the intended release and verify release
   checksums from the packaging output.

## Release and dependency hygiene

Builds should use the committed `Cargo.lock` (`cargo build --release --locked`).
Run the standard checks before release:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo audit   # requires `cargo install cargo-audit`
```

The packaging release scripts produce a `SHA256SUMS`-style checksum file next
to the built artifacts. See `packaging/ubuntu/build-release.sh` and
`packaging/windows/Build-Release.ps1`.
