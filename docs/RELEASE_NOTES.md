# Sentinel 0.1.0 release notes

Release date: 2026-12-31

This is the first release candidate of Sentinel, a local-first, read-only
endpoint security monitor for Ubuntu 22.04/24.04 LTS and Windows 10/11
(x86_64). It monitors and reports only: it never blocks, kills, quarantines,
or modifies firewall, service, or system settings.

## Highlights

### Telemetry

- Native Windows collectors for OS, network interfaces, processes, installed
  software, listening TCP/UDP sockets with PID attribution, firewall profiles
  and read-only `netsh` rules, SCM service queries, Defender status, and
  Security event IDs 4624/4625/4740.
- Native Ubuntu collectors for OS, interfaces, processes, dpkg software,
  `/proc/net` TCP/UDP sockets with inode-to-PID attribution, sshd
  authentication lines from `/var/log/auth.log`, and read-only ufw profile and
  user-rule parsing.
- Every collector reports explicit coverage (`success`, `partial`,
  `permission_required`, `unsupported`, `failed`); missing telemetry is never
  presented as clean.

### Detection and storage

- Deterministic fingerprints and finding lifecycle (new, changed, severity
  increased, resolved, reopened, suppressed) with baseline creation on first
  run and audited approval/suppression with optional expiry.
- SQLite storage with migrations, foreign keys, WAL mode, busy timeout,
  parameterized queries, and atomic finding/outbox transactions.
- Rules NET-001/002, AUTH-001/002, FW-001/002, PROC-001, VULN-001/002, and
  SYS-001 with transparent risk scoring and coverage-aware confidence.
- Operator-provided local JSON or HTTPS advisory feeds with bounded fetches,
  disk caching, and explicit stale/unavailable state; no feed is bundled.

### Reporting, notifications, and dashboard

- Standalone HTML reports with inline CSS, strict CSP, no JavaScript, no
  external resources, UTC-stored timestamps rendered with explicit timezone,
  URL redaction, and explicit coverage warnings.
- Atomic report writes that refuse to overwrite an existing file and clean up
  temporary files on failure; a redacted example is in
  `docs/samples/sample-report.html`.
- Optional Telegram delivery to the fixed `api.telegram.org` host with 5 s
  connect / 20 s request timeouts, response-size caps, bounded retries,
  `retry_after` handling, sanitized errors, plain-text messages, and a
  standalone HTML report attachment. Messages never contain dashboard URLs.
- Read-only dashboard fixed to `127.0.0.1:8787` with host-header validation,
  CSP and security headers, bounded read-only JSON endpoints, and no
  state-changing routes.
- Foreground runtime with heartbeat, continuous port/process loops,
  non-overlapping hourly full scans, outbox delivery/retries, reminders,
  hourly summaries, daily retention cleanup, and graceful shutdown with
  interrupted-scan recovery.

### Packaging and documentation

- Ubuntu installer creating a dedicated unprivileged `sentinel` system user,
  hardened systemd unit, `/etc/sentinel` config, and restricted
  `/var/lib/sentinel` state; uninstall preserves data by default.
- Windows installer creating `%ProgramData%\Sentinel` with restrictive ACLs
  and a visible per-user `SentinelMonitor` logon task when elevated; a standard
  user install falls back to `%LOCALAPPDATA%\Programs\Sentinel` and
  `%LOCALAPPDATA%\Sentinel`. Uninstall preserves data by default and supports
  `-RemoveData`.
- In-place upgrade behavior: Ubuntu reinstall restarts the service; Windows
  reinstall stops the task, replaces the binary, and re-registers the task.
- Release scripts `packaging/ubuntu/build-release.sh` and
  `packaging/windows/Build-Release.ps1` produce versioned archives with SHA256
  checksums.

## Security and privacy fixes in this release

- Telegram credentials are accepted only from environment variables, are
  redacted from `Debug`/`Display`, logs, diagnostics, reports, and error
  messages, and are never written to the database.
- Configuration rejects unknown and forbidden fields (including dashboard
  bind/port overrides) and does not echo file content in parse errors.
- HTML escaping is covered for report, dashboard, and end-to-end hostile
  device-name rendering; SQL injection tests cover finding filters.
- `cargo fmt`, `cargo clippy -D warnings`, and the full workspace test suite
  pass on the Windows x86_64 development host, including `tests/cli.rs` and
  the Phase 13 hardening integration tests.

## Upgrade and uninstall

Upgrading replaces the binary/unit or binary/task while preserving
configuration and data; database migrations run automatically on startup.
Uninstall keeps the database and reports unless data removal is explicitly
requested. See `docs/USER_GUIDE.md`, `docs/ADMIN_GUIDE.md`, and the packaging
READMEs for commands.

## Known limitations and release gates

- Manual clean-VM install/start/stop/upgrade/uninstall testing on Ubuntu and
  Windows is still required before calling this release production-ready.
- Release binaries are built locally from the committed `Cargo.lock`;
  signed binaries/installers are not provided yet. Verify the generated SHA256
  checksums after transfer.
- Dependency audit (`cargo audit`) has not been run for this candidate because
  `cargo-audit` was not installed on the build host.
- Windows firewall rule parsing requires English `netsh` output; other locales
  report incomplete rule coverage.
- Windows Security event log coverage requires elevation or Event Log Readers.
- Ubuntu auth coverage reads `/var/log/auth.log` only; systemd journal
  ingestion is not implemented and syslog timestamps are UTC approximations.
- Ubuntu service states are derived from process presence; unseen units report
  `unknown`, never `stopped`.
- Ubuntu firewall coverage reads `/etc/ufw` files only; nftables/iptables rules
  outside ufw tuples are not interpreted and `ufw` is never executed.
- Windows packaging uses a visible Task Scheduler logon task; there is no
  Windows SCM service entry point in this release.
- No OSV/NVD online synchronization; vulnerability matching depends on an
  operator-provided feed.
- The SQLite database is local and protected only by OS permissions; at-rest
  encryption is not provided.
- Sentinel is a monitoring aid, not an EDR replacement and not proof that a
  host is clean. A local administrator-level attacker can disable or tamper
  with the agent or its database.
