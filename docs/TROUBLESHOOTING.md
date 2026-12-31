# Sentinel troubleshooting guide

Start with:

```sh
sentinel doctor
sentinel version
```

Never paste bot tokens, chat IDs, or sensitive report contents into issues or
diagnostics. `doctor` and `sentinel` diagnostics redact secrets, but logs from
other tools may not.

## `doctor` reports a configuration error

- Unknown fields are rejected, including forbidden keys such as
  `dashboard.port`, `dashboard.bind_address`, and
  `telegram.include_dashboard_url`.
- `alerts.minimum_severity` must be `medium`, `high`, or `critical`.
- Intervals, retention days, and severity values must be within documented
  ranges; see [CONFIGURATION.md](CONFIGURATION.md).
- Parse errors report line/column and a message without echoing file content.

## `doctor` reports Telegram missing variables

Set both `SENTINEL_TELEGRAM_BOT_TOKEN` and `SENTINEL_TELEGRAM_CHAT_ID` in the
environment of the process that runs `sentinel` (not just your interactive
shell). For the Ubuntu systemd unit, use a root-owned drop-in environment file
with mode 0640. For Windows, set user environment variables and restart the
`SentinelMonitor` task/logon session.

If the bot token is invalid or the chat is wrong, Telegram returns a permanent
4xx error; the outbox job is retained as `failed` with a sanitized error and is
visible on the dashboard notifications page. Rate limits (`429`) and 5xx
failures are retried with bounded exponential backoff and honor
`retry_after` up to one hour. Undelivered jobs stay local until they expire
under retention cleanup.

## Dashboard fails to start or is unreachable

- The bind address is fixed at `127.0.0.1:8787` and cannot be changed.
- Another process may already use port 8787. Find and stop that process, or set
  `[dashboard] enabled = false` to run without the dashboard.
- The server only accepts local requests with a valid loopback `Host` header
  and rejects state-changing methods. It is intentionally unreachable from
  other machines; do not add tunnels, proxies, or firewall openings.
- If the agent is not running, the dashboard is not served and health may show
  as stale or stopped.

## Scan returns partial coverage or `permission_required`

Partial coverage is normal and intentional when a source is restricted. Check
the per-collector errors in `sentinel scan` or the latest report.

- **Windows auth events:** the Security event channel requires an elevated
  process or membership in *Event Log Readers*. Without it, auth coverage is
  `permission_required`, not clean.
- **Windows firewall rules:** rule enumeration parses English `netsh
  advfirewall` output. Non-English locales report incomplete rule coverage
  (`rules_complete = false`) and suppress FW-002 decisions rather than guessing.
- **Windows Defender:** absence of Defender registry data reports `unsupported`
  rather than healthy.
- **Ubuntu auth events:** coverage reads `/var/log/auth.log`. A missing file
  reports `unsupported` (systemd journal ingestion is not yet implemented); a
  restricted file reports `permission_required` (the `adm` group may be needed).
  Timestamps are UTC approximations because syslog lines have no timezone.
- **Ubuntu firewall:** reads `/etc/ufw/ufw.conf` and `/etc/ufw/user.rules`.
  Missing or unreadable files report explicit errors and `rules_complete =
  false`; Sentinel never invokes `ufw` or changes rules.
- **Ubuntu services:** state is derived from process presence. Seen daemons
  report `running`; unseen units report `unknown`, never a confident `stopped`.
- **Ubuntu Defender:** reports `unsupported` (Windows-only).

Exit code `2` from `sentinel scan` means the scan failed with no usable
coverage. Check the error summaries and rerun `doctor`.

## Vulnerability findings are unavailable or stale

No advisory feed is bundled. Configure one:

- `SENTINEL_ADVISORY_FEED_PATH=/path/to/advisories.json` for a local feed, or
- `SENTINEL_ADVISORY_FEED_URL=https://...` for an HTTPS feed.

Unconfigured feeds report `unavailable`, not clean. If a fetch fails, Sentinel
may use a cached feed; stale cache use is marked explicitly with a warning and
never treated as fresh. Feeds are size-limited (5 MiB, 50,000 advisories) and
fetched with 5 s connect / 15 s request timeouts and redirects disabled.

## Reports

- `report --kind incident` requires `--finding-id <ID>`. Find IDs in the
  dashboard findings page or the database.
- Reports refuse to overwrite an existing path. Choose a new `--output` path.
  Writes are atomic; interrupted generation cannot leave a partial file, and
  temporary files are cleaned up on failure.
- Reports are capped at 512 KiB and 60 findings; when truncated they say so.
  Generate an incident report or narrow the time range instead.
- If the database has no completed scan, the report shows coverage `UNKNOWN`
  and warns that absence of findings is not proof of a clean host.
- Reports can be opened offline in any modern browser; they contain no scripts
  or external dependencies and include a strict Content-Security-Policy.

## SQLite database errors / busy database

- Store uses WAL mode, foreign keys, and a 5-second busy timeout. Writes from
  a scan and dashboard reads can overlap; transient `database is locked`
  errors during heavy load are retried by SQLite up to the timeout.
- Ensure the database directory is writable by the service account and has
  free disk space. `doctor` probes writability without creating directories.
- If the process was killed mid-scan, the unfinished scan is marked `failed`
  with `scan was interrupted before completion` on next startup; this is
  expected recovery behavior.
- Before manual backup or repair, stop the service and copy the database plus
  `-wal`/`-shm` files if present.

## Upgrading and uninstall behavior

- Reinstall over an existing installation replaces the binary/unit or
  binary/task while preserving configuration and data.
- Uninstall preserves data by default. Use `--remove-data` (Ubuntu) or
  `-RemoveData` (Windows) only when intentional deletion is wanted.
- If the service fails after an upgrade, check `doctor`, confirm the config is
  still valid under the current schema, and inspect service logs (journald on
  Ubuntu, Task Scheduler history on Windows).

## Collecting diagnostics safely

Useful, secret-free diagnostics:

```sh
sentinel version
sentinel doctor
sentinel scan
sentinel cleanup --dry-run
```

Do not include `SENTINEL_TELEGRAM_BOT_TOKEN`, `SENTINEL_TELEGRAM_CHAT_ID`,
raw environment dumps, or full generated reports containing host data in bug
reports.
