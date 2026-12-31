# Sentinel privacy and data handling

Sentinel is designed to keep monitoring data on the local machine. Nothing is
uploaded anywhere unless the operator explicitly enables Telegram delivery or
configures a remote advisory feed URL.

## What Sentinel collects

- Host metadata: OS name/version/build, architecture, hostname, device label.
- Network interfaces: adapter names, addresses, MAC addresses, MTU, link state.
- Processes: PID, parent PID, process name, executable path when readable, and
  thread count. Sentinel never collects command-line arguments or environment
  variables.
- Listening sockets: protocol, local/remote addresses and ports, state, and
  owning PID/process name when available.
- Installed software: package name, version, publisher/architecture where
  available, and source (dpkg or uninstall registry).
- Security telemetry: firewall profile state and rule metadata, critical
  service state, Defender status (Windows), and authentication events for sshd
  (Ubuntu `auth.log`) or Windows Security events 4624/4625/4740. Authentication
  accounts and source IP addresses are normalized and bounded; raw log lines
  and event XML are not stored.
- Findings, evidence, risk factors, lifecycle events, scan coverage, baseline
  approvals, suppression reasons, audit entries, and notification outbox state.

All collected strings are treated as untrusted and bounded in length.

## Where data is stored

- **SQLite database:** configured by `general.database_path`, by default
  `data/sentinel.sqlite3` relative to the working directory; on Ubuntu
  packages `/var/lib/sentinel/sentinel.sqlite3`; on Windows packages
  `%ProgramData%\Sentinel\sentinel.sqlite3`. Timestamps are stored in UTC
  RFC 3339 format.
- **Generated reports:** under `<database directory>/reports/` by default, or
  an operator-selected path.
- **Advisory feed cache:** `advisory-feed-cache.json` beside the database.
- **Configuration:** at the path selected by `--config`, `SENTINEL_CONFIG`, or
  `config/sentinel.toml`; packaged installs use `/etc/sentinel/sentinel.toml`
  or `%ProgramData%\Sentinel\sentinel.toml`.
- **Logs:** structured logs go to stderr (captured by journald on Ubuntu or
  task/session output on Windows). Secrets are redacted from logs.

Package installers restrict data-directory permissions; for manual installs,
apply restrictive permissions yourself. The database and reports are not
encrypted at rest beyond OS file protections.

## Telegram data transfer

When `[telegram] enabled = true` and credentials are provided, Sentinel sends
to the Telegram Bot API over HTTPS:

- concise plain-text alert and hourly summary messages;
- a self-contained HTML report attachment containing device label, OS, scan
  coverage, findings, severity, confidence, risk score, bounded evidence, and
  remediation suggestions.

This is an external data transfer chosen by the operator. Messages and
attachments never contain bot tokens, chat IDs, full command lines, raw log
lines, or dashboard URLs. URL-like strings from telemetry are redacted. The
operator can disable Telegram independently of local monitoring; outbox rows
stay local if delivery is disabled or unavailable.

## Advisory feeds

If `SENTINEL_ADVISORY_FEED_PATH` is set, Sentinel reads a local JSON file. If
`SENTINEL_ADVISORY_FEED_URL` is set, Sentinel sends an outbound HTTPS GET to
that operator-configured URL (no redirects, bounded time/size). No other
outbound network requests are made.

## Dashboard

The dashboard binds exclusively to `127.0.0.1:8787`, validates the `Host`
header, sets a strict Content-Security-Policy, is read-only, and never renders
secret values. It is not intended to be shared with other devices; do not use
tunnels, reverse proxies, or port-forwarding.

## Retention and deletion

- `general.data_retention_days` (default 90) controls cleanup of observations,
  old scan runs, resolved findings, delivered outbox rows, and audit entries.
- Unresolved findings and their lifecycle events are preserved.
- Run `sentinel cleanup --dry-run` to preview and `sentinel cleanup` to apply.
  The runtime also runs cleanup daily.
- Uninstall scripts preserve the database and reports by default. Pass
  `--remove-data` (Ubuntu) or `-RemoveData` (Windows) to delete retained data,
  or delete the data directory manually.

## User controls

- Disable individual collectors with `[collectors]` flags.
- Disable the dashboard or Telegram independently.
- Choose `general.timezone = "utc"` or `"local"`; local time is rendered with
  an explicit timezone label and stored timestamps remain UTC.
- Suppress noisy findings with audited reasons and optional expiry.
- Use baseline approval to record expected listeners and firewall rules.

## Limitations

Sentinel is not a guarantee against compromise and is not a replacement for OS
security updates, antivirus/endpoint protection, backups, or professional
incident response. A local administrator-level attacker can disable or tamper
with a local agent or its database.
