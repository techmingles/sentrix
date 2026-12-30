//! Configuration, path, and permission diagnostics for `sentinel doctor`.
//!
//! Diagnostics never print secret values. Telegram credentials are reported
//! only as present (`[REDACTED]`) or missing.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{SecondsFormat, Utc};

use crate::config::{Config, ConfigSource};
use crate::dashboard;
use crate::model::Platform;
use crate::security::{ENV_TELEGRAM_BOT_TOKEN, ENV_TELEGRAM_CHAT_ID, TelegramSecrets};

static PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Outcome of a single diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    /// Check passed.
    Ok,
    /// Informational note; not a problem.
    Info,
    /// Non-blocking warning.
    Warning,
    /// Blocking problem; doctor exits non-zero.
    Fail,
}

impl CheckStatus {
    const fn label(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Info => "INFO",
            Self::Warning => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

/// One diagnostic check and its secret-free detail string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// Short check name.
    pub name: &'static str,
    /// Check outcome.
    pub status: CheckStatus,
    /// Human-readable detail (never contains secrets).
    pub detail: String,
}

/// Complete doctor report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    /// Report generation time in UTC (RFC 3339).
    pub generated_at: String,
    /// Ordered diagnostic checks.
    pub checks: Vec<Check>,
}

impl DoctorReport {
    /// Whether no check failed.
    pub fn passed(&self) -> bool {
        self.checks
            .iter()
            .all(|check| check.status != CheckStatus::Fail)
    }

    /// Render the report as plain text.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "Sentinel doctor (v{})", env!("CARGO_PKG_VERSION"));
        let _ = writeln!(out, "generated_at: {}", self.generated_at);

        for check in &self.checks {
            let _ = writeln!(
                out,
                "[{}] {}: {}",
                check.status.label(),
                check.name,
                check.detail
            );
        }

        let failed = self
            .checks
            .iter()
            .filter(|check| check.status == CheckStatus::Fail)
            .count();
        let warnings = self
            .checks
            .iter()
            .filter(|check| check.status == CheckStatus::Warning)
            .count();

        let result = if failed == 0 { "OK" } else { "ISSUES FOUND" };
        let _ = writeln!(
            out,
            "Result: {result} ({} checks, {failed} failed, {warnings} warnings)",
            self.checks.len()
        );
        out
    }
}

/// Run all diagnostics for the given configuration, secrets, and platform.
pub fn diagnose(
    config: &Config,
    source: &ConfigSource,
    secrets: &TelegramSecrets,
    platform: Platform,
) -> DoctorReport {
    let generated_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let mut checks = Vec::new();

    checks.push(Check {
        name: "configuration",
        status: CheckStatus::Ok,
        detail: format!("valid (source: {source})"),
    });

    checks.push(platform_check(platform));
    checks.push(database_check(&config.general.database_path));
    checks.push(dashboard_check());
    checks.push(telegram_check(config.telegram.enabled, secrets));

    checks.push(Check {
        name: "monitoring",
        status: CheckStatus::Info,
        detail: "read-only collectors, SQLite storage, scheduler, HTML reports, Telegram outbox, \
                 and the loopback dashboard are implemented; `sentinel run` starts monitoring, \
                 and no automatic blocking, termination, or remediation is performed"
            .to_owned(),
    });

    DoctorReport {
        generated_at,
        checks,
    }
}

fn platform_check(platform: Platform) -> Check {
    match platform {
        Platform::Ubuntu | Platform::Windows => Check {
            name: "platform",
            status: CheckStatus::Ok,
            detail: format!(
                "{platform} on {} (supported target; OS inventory is collected read-only)",
                std::env::consts::ARCH
            ),
        },
        Platform::Unknown => Check {
            name: "platform",
            status: CheckStatus::Warning,
            detail: format!(
                "unsupported platform on {}; Sentinel targets Ubuntu and Windows",
                std::env::consts::ARCH
            ),
        },
    }
}

fn database_check(path: &Path) -> Check {
    match probe_writable(path) {
        Ok(ancestor) => Check {
            name: "database",
            status: CheckStatus::Ok,
            detail: format!(
                "{} (writable via {}; SQLite storage opens and migrates on demand)",
                path.display(),
                ancestor.display()
            ),
        },
        Err(reason) => Check {
            name: "database",
            status: CheckStatus::Fail,
            detail: format!("{}: {reason}", path.display()),
        },
    }
}

fn dashboard_check() -> Check {
    match dashboard::ensure_loopback(dashboard::BIND_ADDR) {
        Ok(()) => Check {
            name: "dashboard",
            status: CheckStatus::Ok,
            detail: format!(
                "bind {} (loopback enforced; read-only dashboard binds only this address)",
                dashboard::BIND_ADDR
            ),
        },
        Err(err) => Check {
            name: "dashboard",
            status: CheckStatus::Fail,
            detail: err.to_string(),
        },
    }
}

fn telegram_check(enabled: bool, secrets: &TelegramSecrets) -> Check {
    let token = presence(secrets.bot_token_present());
    let chat = presence(secrets.chat_id_present());

    if !enabled {
        return Check {
            name: "telegram",
            status: CheckStatus::Ok,
            detail: format!("disabled; bot token: {token}; chat ID: {chat}"),
        };
    }

    if secrets.is_complete() {
        Check {
            name: "telegram",
            status: CheckStatus::Ok,
            detail: format!(
                "enabled; bot token: {token}; chat ID: {chat}; outbox deliveries use HTTPS only and are sent without dashboard URLs"
            ),
        }
    } else {
        let mut missing = Vec::new();
        if !secrets.bot_token_present() {
            missing.push(ENV_TELEGRAM_BOT_TOKEN);
        }
        if !secrets.chat_id_present() {
            missing.push(ENV_TELEGRAM_CHAT_ID);
        }
        Check {
            name: "telegram",
            status: CheckStatus::Fail,
            detail: format!(
                "enabled but missing environment variable(s): {}; bot token: {token}; chat ID: {chat}",
                missing.join(", ")
            ),
        }
    }
}

fn presence(present: bool) -> &'static str {
    if present {
        "present [REDACTED]"
    } else {
        "missing"
    }
}

/// Verify a database path is writable without creating missing directories.
///
/// If the file exists it is opened for writing (without truncation). Otherwise
/// the nearest existing ancestor must be a directory where a temporary probe
/// file can be created and removed.
fn probe_writable(path: &Path) -> Result<PathBuf, String> {
    if path.exists() {
        if path.is_dir() {
            return Err("path is a directory, not a database file".to_owned());
        }
        let file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|err| format!("database file is not writable: {err}"))?;
        drop(file);
        return Ok(path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf));
    }

    let existing = nearest_existing_ancestor(path)?;
    if !existing.is_dir() {
        return Err(format!(
            "nearest existing ancestor {} is not a directory",
            existing.display()
        ));
    }

    let nonce = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let probe = existing.join(format!(
        ".sentinel-doctor-probe-{}-{nanos}-{nonce}.tmp",
        std::process::id()
    ));

    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe);
            Ok(existing)
        }
        Err(err) => Err(format!(
            "directory {} is not writable: {err}",
            existing.display()
        )),
    }
}

fn nearest_existing_ancestor(path: &Path) -> Result<PathBuf, String> {
    let mut current = path.to_path_buf();
    loop {
        if current.exists() {
            return Ok(current);
        }
        if !current.pop() || current.as_os_str().is_empty() {
            let dot = PathBuf::from(".");
            if dot.exists() {
                return Ok(dot);
            }
            return Err("no existing ancestor directory".to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::SecretString;

    fn test_config(dir: &Path) -> Config {
        let mut config = Config::default();
        config.general.database_path = dir.join("data").join("sentinel.sqlite3");
        config
    }

    fn find<'a>(report: &'a DoctorReport, name: &str) -> &'a Check {
        report
            .checks
            .iter()
            .find(|check| check.name == name)
            .expect("check present")
    }

    #[test]
    fn healthy_configuration_passes_without_secrets() {
        let dir = tempfile::tempdir().expect("temp dir");
        let config = test_config(dir.path());
        let secrets = TelegramSecrets::default();
        let platform = Platform::detect();

        let report = diagnose(&config, &ConfigSource::Defaults, &secrets, platform);
        assert!(report.passed());
        assert_eq!(find(&report, "configuration").status, CheckStatus::Ok);
        assert_eq!(find(&report, "platform").status, CheckStatus::Ok);
        assert_eq!(find(&report, "database").status, CheckStatus::Ok);
        assert_eq!(find(&report, "dashboard").status, CheckStatus::Ok);
        assert_eq!(find(&report, "telegram").status, CheckStatus::Ok);
        assert_eq!(find(&report, "monitoring").status, CheckStatus::Info);

        let rendered = report.render();
        assert!(rendered.contains("Result: OK"));
        assert!(rendered.contains("127.0.0.1:8787"));
        assert!(rendered.contains("built-in defaults"));
        assert!(rendered.contains("bot token: missing"));
    }

    #[test]
    fn telegram_enabled_without_secrets_fails_without_leaking() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut config = test_config(dir.path());
        config.telegram.enabled = true;
        let secrets = TelegramSecrets::default();

        let report = diagnose(
            &config,
            &ConfigSource::Defaults,
            &secrets,
            Platform::Windows,
        );
        assert!(!report.passed());
        let telegram = find(&report, "telegram");
        assert_eq!(telegram.status, CheckStatus::Fail);
        assert!(telegram.detail.contains(ENV_TELEGRAM_BOT_TOKEN));
        assert!(telegram.detail.contains(ENV_TELEGRAM_CHAT_ID));
        assert!(report.render().contains("Result: ISSUES FOUND"));
    }

    #[test]
    fn telegram_secrets_are_never_rendered() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut config = test_config(dir.path());
        config.telegram.enabled = true;
        let secrets = TelegramSecrets {
            bot_token: Some(SecretString::new("123456:DOCTOR-SECRET-TOKEN")),
            chat_id: Some(SecretString::new("doctor-secret-chat-id")),
        };

        let report = diagnose(&config, &ConfigSource::Defaults, &secrets, Platform::Ubuntu);
        assert!(report.passed());
        let telegram = find(&report, "telegram");
        assert_eq!(telegram.status, CheckStatus::Ok);
        assert!(telegram.detail.contains("present [REDACTED]"));

        let rendered = report.render();
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("DOCTOR-SECRET-TOKEN"));
        assert!(!rendered.contains("doctor-secret-chat-id"));
    }

    #[test]
    fn database_path_blocked_by_a_file_fails() {
        let dir = tempfile::tempdir().expect("temp dir");
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, "not a directory").expect("write blocker file");

        let mut config = Config::default();
        config.general.database_path = blocker.join("sentinel.sqlite3");

        let report = diagnose(
            &config,
            &ConfigSource::Defaults,
            &TelegramSecrets::default(),
            Platform::detect(),
        );
        assert!(!report.passed());
        let database = find(&report, "database");
        assert_eq!(database.status, CheckStatus::Fail);
        assert!(database.detail.contains("not a directory"));
    }

    #[test]
    fn existing_database_file_is_accepted() {
        let dir = tempfile::tempdir().expect("temp dir");
        let db = dir.path().join("existing.sqlite3");
        fs::write(&db, b"").expect("create database placeholder");

        let mut config = Config::default();
        config.general.database_path = db;
        let report = diagnose(
            &config,
            &ConfigSource::Defaults,
            &TelegramSecrets::default(),
            Platform::detect(),
        );
        assert!(report.passed());
        assert_eq!(find(&report, "database").status, CheckStatus::Ok);
    }

    #[test]
    fn unknown_platform_is_a_warning_not_a_failure() {
        let dir = tempfile::tempdir().expect("temp dir");
        let config = test_config(dir.path());
        let report = diagnose(
            &config,
            &ConfigSource::Defaults,
            &TelegramSecrets::default(),
            Platform::Unknown,
        );
        assert!(report.passed());
        assert_eq!(find(&report, "platform").status, CheckStatus::Warning);
        assert!(report.render().contains("1 warnings"));
    }
}
