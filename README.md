# Sentinel

Sentinel is a local-first, read-only endpoint security monitor for Ubuntu and Windows, written in Rust. It collects host inventory, network, and security telemetry, stores findings in local SQLite, and reports through a loopback-only dashboard and Telegram HTML attachments.

> Sentinel is a monitoring aid, not an EDR replacement and not proof of compromise.

## Status

| Phase | Title | Status |
|---|---|---|
| 00 | Requirements and threat model | Complete |
| 01 | Rust foundation (CLI, config, logging, errors, shutdown, CI) | Complete |
| 02 | Platform abstraction and inventory | Complete |
| 03 | Network and listening-port monitoring | Planned |
| 04 | SQLite storage, baselines, deduplication | Planned |
| 05 | Scheduler and continuous monitoring | Planned |
| 06 | Standalone HTML reports | Planned |
| 07 | Telegram notifications | Planned |
| 08 | Local-only dashboard | Planned |
| 09 | Vulnerability engine | Planned |
| 10 | Auth, firewall, and system events | Planned |
| 11 | Correlation, risk, and noise control | Planned |
| 12 | Packaging and services | Planned |
| 13 | Hardening, testing, release | Planned |

Phase 02 adds read-only host inventory (OS, network interfaces, bounded process metadata, and installed software) exposed through `sentinel inventory`. Listening-port collection, storage, scheduling, reports, Telegram, and the dashboard remain explicit stubs or not-implemented commands until their phases are implemented.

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

- `docs/REQUIREMENTS.md` — requirements, supported OS matrix, MVP boundary
- `docs/ARCHITECTURE.md` — components, module layout, runtime modes
- `docs/CONFIGURATION.md` — configuration schema, defaults, validation rules
- `docs/DETECTION_RULES.md` — detection rules, severity, baselines, deduplication
- `docs/DATA_MODEL_AND_STORAGE.md` — SQLite schema and storage rules (Phase 04)
- `docs/THREAT_MODEL.md` — assets, threats, controls, privilege and privacy policy
- `docs/PRIVACY.md` — local data, Telegram transfer, retention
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

## Usage (through Phase 02)

```bash
cargo run -- --help
cargo run -- version
cargo run -- doctor
cargo run -- --config config/sentinel.toml doctor
cargo run -- inventory
cargo run -- inventory --json
```

- Configuration is loaded from `--config <PATH>`, then `SENTINEL_CONFIG`, then `config/sentinel.toml` if present, otherwise built-in defaults. See `config/config.example.toml`.
- Telegram secrets are read only from `SENTINEL_TELEGRAM_BOT_TOKEN` and `SENTINEL_TELEGRAM_CHAT_ID`. Never place secrets in TOML files.
- `inventory` collects a read-only host snapshot: OS name/version/build/architecture/hostname, network interfaces and addresses, process metadata (PID, parent PID, name, executable path when readable, thread count), and installed software from dpkg (Ubuntu) or the uninstall registry (Windows). It prints per-collector coverage status and errors; `--json` emits the full structured snapshot.
- Inventory collectors run without elevation and never read command-line arguments or environment variables. Restricted sources report `permission_required`, `partial`, `unsupported`, or `failed` explicitly instead of an empty success.
- `run` starts the foreground runtime scaffold and exits cleanly on Ctrl+C / SIGTERM. No scheduler or continuous collectors run yet.
- `scan` and `report` return an explicit not-implemented error until Phases 03–06.
- `doctor` validates configuration, platform targeting, path writability, loopback dashboard policy, and Telegram secret presence without printing secrets.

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
