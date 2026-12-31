# Sentinel

Sentinel is a local-first, read-only endpoint security monitor for Ubuntu and Windows, written in Rust. It collects host inventory, network, and security telemetry, stores findings in local SQLite, and reports through a loopback-only dashboard and Telegram HTML attachments.

> Sentinel is a monitoring aid, not an EDR replacement and not proof of compromise.

## Status

| Phase | Title | Status |
|---|---|---|
| 00 | Requirements and threat model | Complete |
| 01 | Rust foundation (CLI, config, logging, errors, shutdown, CI) | Complete |
| 02 | Platform abstraction and inventory | Complete |
| 03 | Network and listening-port monitoring | Complete |
| 04 | SQLite storage, baselines, deduplication | Complete |
| 05 | Scheduler and continuous monitoring | Complete |
| 06 | Standalone HTML reports | Complete |
| 07 | Telegram notifications | Complete |
| 08 | Local-only dashboard | Complete |
| 09 | Vulnerability engine | Complete |
| 10 | Auth, firewall, and system events | Complete |
| 11 | Correlation, risk, and noise control | Complete |
| 12 | Packaging and services | Scripts provided for Windows and Ubuntu; clean-VM install testing pending |
| 13 | Hardening, testing, release | Automated checks, release docs, release notes, and sample report complete; clean-VM and signed-binary release gates pending |

Both target platforms collect telemetry natively. Windows uses IP Helper
socket tables, the Security event channel, registry-backed firewall profile
state plus a read-only `netsh` rule dump, SCM service queries, and Defender
registry status with policy fallbacks. Ubuntu reads `/proc/net` socket tables
with inode-to-PID attribution, sshd outcomes from `/var/log/auth.log`, ufw
profile and user-rule files, and derives critical daemon presence from the
`/proc` inventory. Every collector reports explicit coverage; restricted
sources degrade to `permission_required`, `unsupported`, or `partial` rather
than an empty success.

Phase 13 status: scans persist coverage and findings to SQLite with baseline
lifecycle and deduplication; standalone HTML reports and Telegram delivery are
implemented; the loopback dashboard is served read-only on `127.0.0.1:8787`;
Windows and Ubuntu packaging scripts install/remove an explicit service or
startup task while retaining data on uninstall; report writes are atomic and
refuse overwrite; and end-to-end hardening tests cover secret non-leakage,
self-contained/offline HTML, escaping, and empty-database `UNKNOWN` coverage.
Release scripts produce versioned archives with SHA256 checksums. Manual
clean-VM install/upgrade/uninstall testing and signed binaries remain the
outstanding release gates before calling Sentinel production-ready.

## Product decisions (locked)

- Product: Sentinel
- Core language: Rust
- Targets: Ubuntu Linux (22.04/24.04 LTS, x86_64) and Windows 10/11 (x86_64)
- Runtime: local background process/service on the laptop
- Monitoring: continuous collectors where platform APIs permit, plus a full inventory scan every 60 minutes
- Alerts: Critical, High, and Medium only; configurable threshold within that range
- Notifications: Telegram Bot API (outbound only)
- Telegram payload: concise text plus a self-contained `.html` report attachment; **never include a dashboard URL**
- Dashboard: optional local-only dashboard bound exclusively to `127.0.0.1:8787` (address and port are not configurable)
- Persistence: SQLite on the local machine
- Remote access: out of scope; no public listener, tunnel, reverse proxy, or remote dashboard
- Reports: standalone HTML with embedded CSS and all report data embedded; readable offline
- Alert deduplication: notify on first detection, severity increase, meaningful state change, reopening, or configured reminder interval; never resend unchanged findings each scan
- Safe behaviour: monitor and report only; no automatic kill, block, firewall change, or remediation

## How the coding agent must work

1. Read `AGENTS.md` before making changes.
2. Read the phase documents in `docs/plan/` in numerical order.
3. Implement only the requested phase; do not silently skip ahead.
4. Keep `cargo fmt`, `cargo clippy`, unit tests, and integration tests passing.
5. Do not claim a feature is implemented unless code and tests exist.
6. Do not invent OS telemetry. If a data source is unavailable, return an explicit `Unsupported`/`PermissionRequired` status.
7. Never log Telegram bot tokens, chat IDs, credentials, or sensitive report contents.
8. Use least privilege. Explain when administrator/root permissions are needed and keep the dashboard unprivileged.
9. Every platform-specific feature must have a Windows implementation, an Ubuntu implementation, or an explicit documented limitation.
10. Never bind the dashboard to `0.0.0.0`, a LAN address, or a public interface.

## Documentation

- `docs/USER_GUIDE.md` — install, upgrade, commands, reports, dashboard, Telegram
- `docs/ADMIN_GUIDE.md` — service operation, privileges, secrets, backup, verification
- `docs/TROUBLESHOOTING.md` — common failures and safe diagnostics
- `docs/SUPPORTED_TELEMETRY.md` — telemetry matrix and known limitations
- `docs/RELEASE_NOTES.md` — 0.1.0 release notes and known limitations
- `docs/samples/sample-report.html` — redacted standalone report example (synthetic demo data)
- `docs/REQUIREMENTS.md` — requirements, supported OS matrix, MVP boundary
- `docs/ARCHITECTURE.md` — components, module layout, runtime modes
- `docs/CONFIGURATION.md` — configuration schema, defaults, validation rules, environment variables
- `docs/DETECTION_RULES.md` — detection rules, severity, baselines, deduplication
- `docs/DATA_MODEL_AND_STORAGE.md` — SQLite schema and storage rules (Phase 04)
- `docs/THREAT_MODEL.md` — assets, threats, controls, privilege and privacy policy
- `docs/PRIVACY.md` — local data, Telegram transfer, retention
- `docs/DEPLOYMENT.md` — install paths, startup entry, per-collector privilege matrix
- `packaging/ubuntu/README.md`, `packaging/windows/README.md` — install, upgrade, uninstall, release archives
- `docs/plan/` — phase specifications, backlog, and release checklist

## Build and test

Requires a stable Rust toolchain with `rustfmt` and `clippy` (installed automatically via `rust-toolchain.toml`).

```bash
cargo build
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

CI runs these checks on `ubuntu-latest` and `windows-latest` (see `.github/workflows/ci.yml`).

## Usage

```bash
cargo run -- --help
cargo run -- version
cargo run -- doctor
cargo run -- --config config/sentinel.toml doctor
cargo run -- inventory
cargo run -- inventory --json
cargo run -- scan
cargo run -- report --kind full
cargo run -- baseline list --kind firewall_rule
cargo run -- baseline approve --kind firewall_rule --key "firewall_rule|Allow-Web" --reason "expected dev listener"
cargo run -- baseline suppress --rule NET-002 --entity "tcp|0.0.0.0:8080" --reason "accepted dev window" --expires 24h
cargo run -- cleanup --dry-run
cargo run -- run
```

- `scan` runs one full scan (all enabled collectors plus vulnerability matching) and prints per-collector coverage, errors, finding lifecycle counts, and baseline creation state; exit code 2 marks a failed scan with no usable coverage.
- `report --kind full|manual|hourly|incident` writes a self-contained HTML report (incident reports require `--finding-id`). Reports embed coverage warnings and never contain dashboard links or secrets.
- `baseline create|approve|suppress|list|unsuppress` manages socket and firewall-rule baselines and suppression rules with audited reasons and optional expiry.
- `cleanup` prunes observations, scan runs, resolved findings, delivered outbox rows, and audit entries past the retention window, with `--dry-run` support.
- `run` starts the foreground runtime: loopback dashboard, heartbeat, continuous port/process loops, hourly full scans, Telegram outbox with bounded retries, reminders, hourly summaries, and retention cleanup; shutdown is graceful and interrupted scans are marked failed on restart.

- Configuration is loaded from `--config <PATH>`, then `SENTINEL_CONFIG`, then `config/sentinel.toml` if present, otherwise built-in defaults. See `config/config.example.toml`.
- Telegram secrets are read only from `SENTINEL_TELEGRAM_BOT_TOKEN` and `SENTINEL_TELEGRAM_CHAT_ID`. Never place secrets in TOML files.
- `inventory` collects a read-only host snapshot: OS name/version/build/architecture/hostname, network interfaces and addresses, process metadata (PID, parent PID, name, executable path when readable, thread count), and installed software from dpkg (Ubuntu) or the uninstall registry (Windows). It prints per-collector coverage status and errors; `--json` emits the full structured snapshot.
- Inventory collectors run without elevation and never read command-line arguments or environment variables. Restricted sources report `permission_required`, `partial`, `unsupported`, or `failed` explicitly instead of an empty success.
- `doctor` validates configuration, platform targeting, path writability, loopback dashboard policy, and Telegram secret presence without printing secrets.
- Known telemetry limitations: Windows firewall rule enumeration parses English `netsh` output (other locales report incomplete rule coverage); the Windows Security event log requires elevation or Event Log Readers membership; Ubuntu auth coverage reads `/var/log/auth.log` only (systemd journal ingestion pending, timestamps are UTC approximations because syslog lines carry no timezone); Ubuntu service states are presence-derived and unseen units report `unknown` rather than `stopped`; Defender status is Windows-only; no advisory feed is bundled (an operator-provided local JSON or HTTPS feed is required for vulnerability matching). See `docs/SUPPORTED_TELEMETRY.md` for the full matrix.

## Release build and packaging

```sh
cargo build --release --locked
```

Release archives with checksums can be produced with:

- Ubuntu: `packaging/ubuntu/build-release.sh [OUTPUT_DIR]` → `sentinel-<version>-linux-x86_64.tar.gz` + `SHA256SUMS`
- Windows: `packaging\windows\Build-Release.ps1 [-OutputDir <dir>]` → `sentinel-<version>-windows-x86_64.zip` + `SHA256SUMS.txt`

Installer/uninstaller details, upgrade behavior, and data-retention options are in the packaging READMEs and `docs/USER_GUIDE.md`. The redacted sample report is generated from synthetic demo data by `cargo run --example generate_sample_report -- docs/samples/sample-report.html`.

## Definition of done

Sentinel is ready for a first stable release only when:
- It builds and tests on both target operating systems.
- It runs without administrator privileges for supported basic monitoring.
- Privileged data sources degrade gracefully and explain missing permissions.
- The dashboard binds only to loopback.
- Telegram messages contain no dashboard link.
- HTML reports work offline and escape untrusted data.
- Secrets are stored outside source control and are redacted from logs.
- Duplicate findings are suppressed according to documented rules.
- Hourly scans continue after transient errors and report partial results honestly.
- Install, upgrade, uninstall, and service recovery instructions are tested.
