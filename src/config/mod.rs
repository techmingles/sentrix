//! Typed configuration loading, defaults, and validation.
//!
//! Configuration is TOML with `deny_unknown_fields` at every level. Secrets are
//! never part of this schema; Telegram credentials live in environment
//! variables only (see [`crate::security`]).

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::Severity;

/// Default configuration file path, relative to the working directory.
pub const DEFAULT_CONFIG_PATH: &str = "config/sentinel.toml";
/// Environment variable that can point to a configuration file.
pub const ENV_CONFIG_PATH: &str = "SENTINEL_CONFIG";

/// Maximum accepted length of `general.device_name` in characters.
pub const MAX_DEVICE_NAME_LEN: usize = 128;
/// Maximum accepted retention period in days.
pub const MAX_DATA_RETENTION_DAYS: u32 = 3650;
/// Minimum full-scan interval in minutes.
pub const MIN_FULL_SCAN_INTERVAL_MINUTES: u32 = 1;
/// Minimum listening-port inventory interval in seconds.
pub const MIN_PORT_INVENTORY_INTERVAL_SECONDS: u32 = 5;
/// Minimum process inventory interval in seconds.
pub const MIN_PROCESS_INVENTORY_INTERVAL_SECONDS: u32 = 30;
/// Minimum reminder interval in hours.
pub const MIN_REMINDER_INTERVAL_HOURS: u32 = 1;

/// Root configuration object.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// General device, timezone, storage, and retention settings.
    pub general: GeneralConfig,
    /// Monitoring cadence settings.
    pub monitoring: MonitoringConfig,
    /// Alert thresholds and summary settings.
    pub alerts: AlertsConfig,
    /// Local dashboard settings (bind address and port are intentionally absent).
    pub dashboard: DashboardConfig,
    /// Telegram delivery settings (credentials come from environment variables).
    pub telegram: TelegramConfig,
    /// Per-collector enable flags.
    pub collectors: CollectorsConfig,
}

/// `[general]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeneralConfig {
    /// Human-readable device label used in reports and alerts.
    pub device_name: String,
    /// Timezone label: `local` or `utc`.
    pub timezone: String,
    /// SQLite database path (relative paths resolve against the working directory).
    pub database_path: PathBuf,
    /// Retention period for observations and old reports, in days.
    pub data_retention_days: u32,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            device_name: "local-device".to_owned(),
            timezone: "local".to_owned(),
            database_path: PathBuf::from("data/sentinel.sqlite3"),
            data_retention_days: 90,
        }
    }
}

/// `[monitoring]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MonitoringConfig {
    /// Whether continuous lightweight monitoring loops are enabled.
    pub continuous: bool,
    /// Interval between full inventory scans, in minutes.
    pub full_scan_interval_minutes: u32,
    /// Whether to run an inventory scan at startup.
    pub startup_scan: bool,
    /// Interval between listening-port inventories, in seconds.
    pub port_inventory_interval_seconds: u32,
    /// Interval between process inventories, in seconds.
    pub process_inventory_interval_seconds: u32,
}

impl Default for MonitoringConfig {
    fn default() -> Self {
        Self {
            continuous: true,
            full_scan_interval_minutes: 60,
            startup_scan: true,
            port_inventory_interval_seconds: 60,
            process_inventory_interval_seconds: 300,
        }
    }
}

/// `[alerts]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AlertsConfig {
    /// Minimum severity that produces a Telegram alert (`medium`, `high`, or `critical`).
    pub minimum_severity: Severity,
    /// Whether unchanged findings are deduplicated across scans.
    pub deduplicate: bool,
    /// Reminder interval for unresolved high/critical findings, in hours.
    pub reminder_interval_hours: u32,
    /// Whether hourly consolidated summaries are enabled.
    pub send_hourly_summary: bool,
    /// Whether empty hourly summaries are sent (default `false`).
    pub send_empty_hourly_summary: bool,
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            minimum_severity: Severity::Medium,
            deduplicate: true,
            reminder_interval_hours: 24,
            send_hourly_summary: true,
            send_empty_hourly_summary: false,
        }
    }
}

/// `[dashboard]` section.
///
/// The bind address and port are compile-time constants in [`crate::dashboard`]
/// and cannot be configured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DashboardConfig {
    /// Whether the local dashboard is enabled once implemented.
    pub enabled: bool,
}

impl Default for DashboardConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

/// `[telegram]` section.
///
/// Bot token and chat ID are read from environment variables, and HTML report
/// attachments are always sent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TelegramConfig {
    /// Whether Telegram delivery is enabled once implemented.
    pub enabled: bool,
}

/// `[collectors]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CollectorsConfig {
    /// Enable network collector.
    pub network: bool,
    /// Enable listening-port collector.
    pub listening_ports: bool,
    /// Enable process inventory collector.
    pub processes: bool,
    /// Enable firewall collector.
    pub firewall: bool,
    /// Enable authentication-event collector.
    pub authentication_events: bool,
    /// Enable installed-software inventory collector.
    pub software_inventory: bool,
    /// Enable vulnerability matching.
    pub vulnerability_matching: bool,
}

impl Default for CollectorsConfig {
    fn default() -> Self {
        Self {
            network: true,
            listening_ports: true,
            processes: true,
            firewall: true,
            authentication_events: true,
            software_inventory: true,
            vulnerability_matching: true,
        }
    }
}

/// Where the active configuration came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSource {
    /// Built-in defaults; no configuration file was loaded.
    Defaults,
    /// Configuration loaded from a file.
    File(PathBuf),
}

impl fmt::Display for ConfigSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Defaults => f.write_str("built-in defaults"),
            Self::File(path) => write!(f, "{}", path.display()),
        }
    }
}

/// Configuration loading, parsing, and validation errors.
///
/// Parse errors intentionally omit the offending source line so accidental
/// secrets placed in a config file are not echoed in diagnostics.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The configuration file could not be read.
    #[error("failed to read config file {path}: {source}")]
    Read {
        /// Path that was read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The file is not valid TOML or violates the schema.
    #[error("invalid TOML in {location} at line {line}, column {column}: {message}")]
    Parse {
        /// File path or test label.
        location: String,
        /// 1-based line number.
        line: usize,
        /// 1-based column number.
        column: usize,
        /// Error message without the source snippet.
        message: String,
    },
    /// One or more validation rules failed.
    #[error("invalid configuration: {}", .0.join("; "))]
    Validation(Vec<String>),
}

impl Config {
    /// Parse and validate configuration from a TOML string.
    pub fn from_toml_str(input: &str, location: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(input).map_err(|err| {
            let (line, column) = err
                .span()
                .map(|span| line_column(input, span.start))
                .unwrap_or((1, 1));
            ConfigError::Parse {
                location: location.to_owned(),
                line,
                column,
                message: err.message().to_owned(),
            }
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Load and validate configuration from a file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let input = fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&input, &format!("file {}", path.display()))
    }

    /// Resolve configuration using the documented precedence:
    /// explicit `--config`, then `SENTINEL_CONFIG`, then the default candidate
    /// path if it exists, otherwise built-in defaults.
    pub fn resolve(
        explicit: Option<&Path>,
        env_value: Option<&str>,
        default_path: &Path,
    ) -> Result<(Self, ConfigSource), ConfigError> {
        let selected = if let Some(path) = explicit {
            Some(path.to_path_buf())
        } else if let Some(value) = env_value.map(str::trim).filter(|value| !value.is_empty()) {
            Some(PathBuf::from(value))
        } else if default_path.exists() {
            Some(default_path.to_path_buf())
        } else {
            None
        };

        match selected {
            Some(path) => {
                let config = Self::load(&path)?;
                Ok((config, ConfigSource::File(path)))
            }
            None => Ok((Self::default(), ConfigSource::Defaults)),
        }
    }

    /// Validate all configuration rules, reporting every violation found.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut issues: Vec<String> = Vec::new();

        let device_name = &self.general.device_name;
        if device_name.trim().is_empty() {
            issues.push("general.device_name must not be empty".to_owned());
        }
        if device_name.chars().count() > MAX_DEVICE_NAME_LEN {
            issues.push(format!(
                "general.device_name must be at most {MAX_DEVICE_NAME_LEN} characters"
            ));
        }
        if device_name.chars().any(char::is_control) {
            issues.push("general.device_name must not contain control characters".to_owned());
        }

        let timezone = self.general.timezone.trim().to_ascii_lowercase();
        if timezone != "local" && timezone != "utc" {
            issues.push("general.timezone must be `local` or `utc`".to_owned());
        }

        if self.general.database_path.as_os_str().is_empty() {
            issues.push("general.database_path must not be empty".to_owned());
        }

        if !(1..=MAX_DATA_RETENTION_DAYS).contains(&self.general.data_retention_days) {
            issues.push(format!(
                "general.data_retention_days must be between 1 and {MAX_DATA_RETENTION_DAYS}"
            ));
        }

        if self.monitoring.full_scan_interval_minutes < MIN_FULL_SCAN_INTERVAL_MINUTES {
            issues.push(format!(
                "monitoring.full_scan_interval_minutes must be at least {MIN_FULL_SCAN_INTERVAL_MINUTES}"
            ));
        }
        if self.monitoring.port_inventory_interval_seconds < MIN_PORT_INVENTORY_INTERVAL_SECONDS {
            issues.push(format!(
                "monitoring.port_inventory_interval_seconds must be at least {MIN_PORT_INVENTORY_INTERVAL_SECONDS}"
            ));
        }
        if self.monitoring.process_inventory_interval_seconds
            < MIN_PROCESS_INVENTORY_INTERVAL_SECONDS
        {
            issues.push(format!(
                "monitoring.process_inventory_interval_seconds must be at least {MIN_PROCESS_INVENTORY_INTERVAL_SECONDS}"
            ));
        }

        if !self.alerts.minimum_severity.is_alertable() {
            issues.push(
                "alerts.minimum_severity must be `medium`, `high`, or `critical` (Telegram alerts are limited to Medium and above)"
                    .to_owned(),
            );
        }
        if self.alerts.reminder_interval_hours < MIN_REMINDER_INTERVAL_HOURS {
            issues.push(format!(
                "alerts.reminder_interval_hours must be at least {MIN_REMINDER_INTERVAL_HOURS}"
            ));
        }
        if self.alerts.send_empty_hourly_summary && !self.alerts.send_hourly_summary {
            issues.push(
                "alerts.send_empty_hourly_summary requires alerts.send_hourly_summary = true"
                    .to_owned(),
            );
        }

        if issues.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Validation(issues))
        }
    }
}

fn line_column(input: &str, offset: usize) -> (usize, usize) {
    let mut line = 1;
    let mut column = 1;
    for (index, ch) in input.char_indices() {
        if index >= offset {
            break;
        }
        if ch == '\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }
    (line, column)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;

    const EXAMPLE: &str = include_str!("../../config/config.example.toml");

    fn parse(input: &str) -> Result<Config, ConfigError> {
        Config::from_toml_str(input, "test")
    }

    #[test]
    fn example_config_matches_defaults_and_validates() {
        let example = parse(EXAMPLE).expect("example config must be valid");
        assert_eq!(example, Config::default());

        let defaults = Config::default();
        assert_eq!(defaults.general.device_name, "local-device");
        assert_eq!(defaults.general.timezone, "local");
        assert_eq!(
            defaults.general.database_path,
            PathBuf::from("data/sentinel.sqlite3")
        );
        assert_eq!(defaults.general.data_retention_days, 90);
        assert!(defaults.monitoring.continuous);
        assert_eq!(defaults.monitoring.full_scan_interval_minutes, 60);
        assert!(defaults.monitoring.startup_scan);
        assert_eq!(defaults.monitoring.port_inventory_interval_seconds, 60);
        assert_eq!(defaults.monitoring.process_inventory_interval_seconds, 300);
        assert_eq!(defaults.alerts.minimum_severity, Severity::Medium);
        assert!(defaults.alerts.deduplicate);
        assert_eq!(defaults.alerts.reminder_interval_hours, 24);
        assert!(defaults.alerts.send_hourly_summary);
        assert!(!defaults.alerts.send_empty_hourly_summary);
        assert!(defaults.dashboard.enabled);
        assert!(!defaults.telegram.enabled);
        assert!(defaults.collectors.network);
        assert!(defaults.collectors.listening_ports);
        assert!(defaults.collectors.processes);
        assert!(defaults.collectors.firewall);
        assert!(defaults.collectors.authentication_events);
        assert!(defaults.collectors.software_inventory);
        assert!(defaults.collectors.vulnerability_matching);
    }

    #[test]
    fn empty_file_yields_defaults() {
        assert_eq!(
            parse("").expect("empty config uses defaults"),
            Config::default()
        );
    }

    #[test]
    fn partial_sections_inherit_defaults() {
        let config = parse(
            "[general]\ndevice_name = \"work-laptop\"\n[alerts]\nminimum_severity = \"high\"\n",
        )
        .expect("partial config is valid");
        assert_eq!(config.general.device_name, "work-laptop");
        assert_eq!(config.general.data_retention_days, 90);
        assert_eq!(config.alerts.minimum_severity, Severity::High);
        assert_eq!(config.monitoring.full_scan_interval_minutes, 60);
    }

    #[test]
    fn rejects_unknown_and_forbidden_fields() {
        let dashboard_port = parse("[dashboard]\nport = 9000\n").expect_err("port is not allowed");
        assert!(dashboard_port.to_string().contains("port"));

        let bind = parse("[dashboard]\nbind_address = \"0.0.0.0\"\n")
            .expect_err("bind address is not allowed");
        assert!(bind.to_string().contains("bind_address"));

        let dashboard_url = parse("[telegram]\ninclude_dashboard_url = true\n")
            .expect_err("dashboard URLs are forbidden");
        assert!(dashboard_url.to_string().contains("include_dashboard_url"));

        let attachment = parse("[telegram]\nsend_html_attachment = false\n")
            .expect_err("attachments are mandatory");
        assert!(attachment.to_string().contains("send_html_attachment"));

        let unknown_top = parse("[general]\nfoo = \"bar\"\n").expect_err("unknown field rejected");
        assert!(unknown_top.to_string().contains("foo"));
    }

    #[test]
    fn rejects_secret_fields_without_echoing_value() {
        let err = parse("[telegram]\nbot_token = \"123456:SUPER-SECRET-TOKEN\"\n")
            .expect_err("secret fields are rejected");
        let rendered = err.to_string();
        assert!(rendered.contains("bot_token"));
        assert!(!rendered.contains("SUPER-SECRET-TOKEN"));
    }

    #[test]
    fn rejects_unknown_severity_name() {
        let err = parse("[alerts]\nminimum_severity = \"urgent\"\n").expect_err("bad severity");
        let rendered = err.to_string();
        assert!(rendered.contains("invalid TOML"));
        assert!(rendered.contains("line 2"));
    }

    #[test]
    fn rejects_non_alertable_minimum_severity() {
        for severity in ["info", "low"] {
            let input = format!("[alerts]\nminimum_severity = \"{severity}\"\n");
            let err = parse(&input).expect_err("threshold must be alertable");
            assert!(err.to_string().contains("alerts.minimum_severity"));
        }
        for severity in ["medium", "high", "critical"] {
            let input = format!("[alerts]\nminimum_severity = \"{severity}\"\n");
            assert!(parse(&input).is_ok(), "{severity} must be accepted");
        }
    }

    #[test]
    fn rejects_out_of_range_and_invalid_values() {
        let err = parse("[general]\ndevice_name = \"   \"\n").expect_err("blank device name");
        assert!(err.to_string().contains("general.device_name"));

        let err = parse("[general]\ntimezone = \"Mars/Olympus\"\n").expect_err("bad timezone");
        assert!(err.to_string().contains("general.timezone"));

        let err = parse("[general]\ndata_retention_days = 0\n").expect_err("zero retention");
        assert!(err.to_string().contains("general.data_retention_days"));

        let err = parse("[monitoring]\nfull_scan_interval_minutes = 0\n").expect_err("zero scan");
        assert!(
            err.to_string()
                .contains("monitoring.full_scan_interval_minutes")
        );

        let err = parse("[monitoring]\nport_inventory_interval_seconds = 4\n")
            .expect_err("too-fast port inventory");
        assert!(
            err.to_string()
                .contains("monitoring.port_inventory_interval_seconds")
        );

        let err = parse("[monitoring]\nprocess_inventory_interval_seconds = 29\n")
            .expect_err("too-fast process inventory");
        assert!(
            err.to_string()
                .contains("monitoring.process_inventory_interval_seconds")
        );

        let err = parse("[alerts]\nreminder_interval_hours = 0\n").expect_err("zero reminder");
        assert!(err.to_string().contains("alerts.reminder_interval_hours"));

        let err =
            parse("[alerts]\nsend_hourly_summary = false\nsend_empty_hourly_summary = true\n")
                .expect_err("empty summary without summary");
        assert!(err.to_string().contains("alerts.send_empty_hourly_summary"));
    }

    #[test]
    fn reports_all_validation_issues_together() {
        let err =
            parse("[general]\ntimezone = \"bad\"\n[monitoring]\nfull_scan_interval_minutes = 0\n")
                .expect_err("multiple issues");
        let rendered = err.to_string();
        assert!(rendered.contains("general.timezone"));
        assert!(rendered.contains("monitoring.full_scan_interval_minutes"));
    }

    #[test]
    fn parse_error_reports_line_and_column() {
        let err = parse("[general]\ndevice_name = \n").expect_err("syntax error");
        match err {
            ConfigError::Parse { line, column, .. } => {
                assert_eq!(line, 2);
                assert!(column >= 1);
            }
            other => panic!("expected parse error, got {other:?}"),
        }
    }

    #[test]
    fn missing_explicit_config_file_is_an_error() {
        let err = Config::load(Path::new("definitely-not-a-real-config-file.toml"))
            .expect_err("missing file must fail");
        assert!(matches!(err, ConfigError::Read { .. }));
    }

    #[test]
    fn resolve_precedence_explicit_then_env_then_default_then_builtin() {
        let dir = tempfile::tempdir().expect("temp dir");
        let explicit = dir.path().join("explicit.toml");
        let env_path = dir.path().join("env.toml");
        let default_path = dir.path().join("default.toml");
        fs::write(&explicit, "[general]\ndevice_name = \"explicit-device\"\n").expect("write");
        fs::write(&env_path, "[general]\ndevice_name = \"env-device\"\n").expect("write");
        fs::write(
            &default_path,
            "[general]\ndevice_name = \"default-device\"\n",
        )
        .expect("write");

        let (config, source) = Config::resolve(
            Some(&explicit),
            Some(env_path.to_str().expect("utf8 path")),
            &default_path,
        )
        .expect("resolve explicit");
        assert_eq!(config.general.device_name, "explicit-device");
        assert_eq!(source, ConfigSource::File(explicit));

        let (config, _) = Config::resolve(
            None,
            Some(env_path.to_str().expect("utf8 path")),
            &default_path,
        )
        .expect("resolve env");
        assert_eq!(config.general.device_name, "env-device");

        let (config, _) =
            Config::resolve(None, Some("  "), &default_path).expect("resolve default");
        assert_eq!(config.general.device_name, "default-device");

        let missing = dir.path().join("missing.toml");
        let (config, source) = Config::resolve(None, None, &missing).expect("resolve builtin");
        assert_eq!(config, Config::default());
        assert_eq!(source, ConfigSource::Defaults);
    }
}
