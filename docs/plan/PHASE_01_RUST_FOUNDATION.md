# Phase 01 - Rust foundation

Status: Complete (Windows local validation; Ubuntu CI workflow added but not yet executed remotely)

## Goal
Create a clean, testable Rust application skeleton that builds on Ubuntu and Windows.

## Tasks
1. Initialize Cargo project and lock dependencies.
2. Add modules for app, config, model, platform, collectors, detectors, storage, reports, notifications, dashboard, scheduler.
3. Add CLI commands: `run`, `scan`, `report`, `doctor`, `version`.
4. Implement typed configuration with validation.
5. Implement structured tracing with secret redaction.
6. Add typed error model and graceful shutdown.
7. Add CI for Ubuntu and Windows.

## Suggested dependencies
Use current stable compatible releases of `tokio`, `serde`, `serde_json`, `toml`, `clap`, `tracing`, `tracing-subscriber`, `thiserror`, `anyhow`, `chrono`, `uuid`, `directories`, `figment` (optional), and `tempfile` for tests. Verify crate maintenance and MSRV before adding.

## Tests
- Config defaults and invalid values.
- Secret values never appear in debug output/log formatting.
- CLI help and version.
- Graceful shutdown.
- Build on Ubuntu and Windows CI.

## Acceptance criteria
- `cargo fmt`, clippy, and tests pass.
- `sentinel doctor` prints configuration and permission diagnostics without secrets.
- No collector or dashboard feature is falsely represented as complete.

## Agent prompt
Implement Phase 01 only. Add the Cargo project, CLI, config validation, logging, errors, CI, and tests. Keep platform collectors as explicit stubs returning `Unsupported`. Run all checks and report exact results.

## Implementation checklist and notes

Implemented:
- Single root Cargo package with an empty `[workspace]` table (`Cargo.toml`, `Cargo.lock`), `rust-toolchain.toml` (stable, `rustfmt`, `clippy`), `.gitignore`.
- Modules: `app`, `baseline`, `cli`, `collectors`, `config`, `dashboard`, `detectors`, `doctor`, `error`, `logging`, `model`, `notifications`, `platform`, `reports`, `scheduler`, `security`, `storage`.
- CLI commands: `run`, `scan`, `report`, `doctor`, `version` with global `--config <PATH>`.
- Typed TOML configuration (`serde`, `deny_unknown_fields`) mirroring `config/config.example.toml`; loading precedence `--config` → `SENTINEL_CONFIG` → `config/sentinel.toml` → defaults; validation rejects unknown keys, non-alertable thresholds (`info`/`low`), unsafe intervals, invalid timezone, and forbidden dashboard/Telegram options.
- Secret handling: `SecretString` / `TelegramSecrets` redact `Debug`/`Display`; Telegram credentials read only from `SENTINEL_TELEGRAM_BOT_TOKEN` and `SENTINEL_TELEGRAM_CHAT_ID`; config parse errors omit source snippets.
- Structured `tracing` logging to stderr with `SENTINEL_LOG` filter (default `info`); redaction covered by a log-capture test.
- Typed domain enums (`Severity`, `FindingStatus`, `CollectorStatus`, `Platform`, `ScanKind`, `ScanRunStatus`) and typed errors (`SentinelError`, `ConfigError`, `LoggingError`, `BindPolicyError`).
- Graceful shutdown: `run` waits for Ctrl+C (and SIGTERM on Unix); `run_until` tested with an injectable shutdown future.
- Dashboard policy: bind address constant `127.0.0.1:8787`, only exact IPv4 loopback accepted; dashboard server remains an `Unsupported` stub until Phase 08.
- `doctor`: reports config source/validity, platform, database path writability (probe file, no target dirs created), dashboard loopback policy, Telegram secret presence (`present [REDACTED]`/`missing`), and explicit not-implemented monitoring notice.
- CI workflow `.github/workflows/ci.yml` runs fmt, clippy `-D warnings`, and tests on `ubuntu-latest` and `windows-latest`.
- Tests: 32 unit tests and 11 integration tests in `tests/cli.rs`.

Explicit stubs (return `CollectorStatus::Unsupported`): `platform`, `collectors`, `detectors`, `baseline`, `scheduler`, `storage`, `reports`, `notifications`, `dashboard` server. `scan` and `report` load/validate config then return an explicit not-implemented error; `run` logs startup policy and waits for shutdown without starting collectors.

Commands run on Windows (rustc 1.101.0, cargo 1.101.0):
- `cargo fmt --all -- --check` — pass
- `cargo clippy --workspace --all-targets --all-features -- -D warnings` — pass
- `cargo test --workspace --all-features` — pass (32 unit, 11 integration, 0 doc-tests)
- `cargo check --workspace --all-targets --all-features --target x86_64-unknown-linux-gnu` — pass (type-check with `rust-std` for Linux; does not link or execute Linux tests)
- `cargo clippy --workspace --all-targets --all-features --target x86_64-unknown-linux-gnu -- -D warnings` — pass

Known limitations:
- Ubuntu native build/test execution not yet performed (Windows-only developer machine, no WSL); cross-target Linux type-check passes, and the CI workflow is ready to run once a remote repository exists.
- `doctor` does not test Telegram connectivity yet (Phase 07); it validates secret presence only.
- No collector, persistence, scheduler, reporting, Telegram delivery, or dashboard functionality is implemented in Phase 01.

Next phase: Phase 02 — platform abstraction and inventory.
