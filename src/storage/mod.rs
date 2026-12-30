//! SQLite persistence, migrations, finding lifecycle, baseline storage,
//! notification outbox, and retention cleanup.
//!
//! All timestamps are stored as UTC RFC 3339 strings with millisecond
//! precision. Every dynamic SQL value is bound through parameters; no user or
//! telemetry text is interpolated into SQL.

mod baseline;
mod findings;
mod outbox;
mod scan;

#[cfg(test)]
mod tests;

pub use baseline::{BaselineEntry, BaselineSummary, SuppressionEntry, suppression_is_active};
pub use findings::{
    ApplyRequest, ApplySummary, ChangeCounts, FindingEventRecord, FindingFilter, LifecycleEvent,
    OutboxContent, SeverityCounts,
};
pub use outbox::{OutboxCounts, OutboxJob};
pub use scan::{
    AuditEntry, CleanupReport, CollectorRun, FeedState, HealthRecord, ObservationRecord, ScanRun,
};

use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::types::Type;
use rusqlite::{Connection, OptionalExtension, Row};
use serde_json::Value;
use thiserror::Error;

use crate::model::{FindingRecord, Severity, parse_confidence, parse_finding_status};

/// Storage layer error.
#[derive(Debug, Error)]
pub enum StorageError {
    /// SQLite error.
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Filesystem error while preparing the database location.
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Input failed validation.
    #[error("invalid storage input: {0}")]
    InvalidInput(String),
    /// A referenced record was not found.
    #[error("record not found: {0}")]
    NotFound(String),
}

/// Storage result alias.
pub type Result<T> = std::result::Result<T, StorageError>;

/// Current schema version.
pub const SCHEMA_VERSION: i64 = 1;

/// SQLite-backed persistence layer.
pub struct Store {
    conn: Connection,
    path: Option<PathBuf>,
}

struct Migration {
    version: i64,
    sql: &'static str,
}

const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    sql: r#"
CREATE TABLE scan_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    profile TEXT NOT NULL DEFAULT 'full',
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,
    device_label TEXT NOT NULL,
    platform TEXT NOT NULL,
    os_name TEXT,
    os_version TEXT,
    coverage_total INTEGER NOT NULL DEFAULT 0,
    coverage_success INTEGER NOT NULL DEFAULT 0,
    summary TEXT
);
CREATE INDEX idx_scan_runs_started ON scan_runs(started_at DESC);
CREATE INDEX idx_scan_runs_kind_started ON scan_runs(kind, started_at DESC);

CREATE TABLE collector_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    collector TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    item_count INTEGER NOT NULL DEFAULT 0,
    errors_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX idx_collector_runs_scan ON collector_runs(scan_id);

CREATE TABLE findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL UNIQUE,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    source TEXT NOT NULL,
    entity_key TEXT NOT NULL,
    correlation_key TEXT NOT NULL,
    status TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    resolved_at TEXT,
    evidence_json TEXT NOT NULL,
    remediation_json TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    risk_factors_json TEXT NOT NULL DEFAULT '[]',
    risk_confidence TEXT NOT NULL DEFAULT 'medium',
    incident_id TEXT NOT NULL,
    last_notified_at TEXT,
    suppression_reason TEXT,
    suppressed_until TEXT,
    last_seen_scan_id INTEGER REFERENCES scan_runs(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_findings_status_severity ON findings(status, severity);
CREATE INDEX idx_findings_rule ON findings(rule_id);
CREATE INDEX idx_findings_incident ON findings(incident_id);
CREATE INDEX idx_findings_last_seen ON findings(last_seen DESC);

CREATE TABLE finding_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    scan_id INTEGER REFERENCES scan_runs(id) ON DELETE SET NULL,
    event_type TEXT NOT NULL,
    from_severity TEXT,
    to_severity TEXT,
    summary TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX idx_finding_events_finding ON finding_events(finding_id, created_at DESC);
CREATE INDEX idx_finding_events_created ON finding_events(created_at DESC);

CREATE TABLE observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER REFERENCES scan_runs(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    entity_key TEXT NOT NULL,
    data_json TEXT NOT NULL,
    observed_at TEXT NOT NULL
);
CREATE INDEX idx_observations_kind_observed ON observations(kind, observed_at DESC);
CREATE INDEX idx_observations_observed ON observations(observed_at);

CREATE TABLE baselines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    entity_key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    approved INTEGER NOT NULL DEFAULT 1,
    source TEXT NOT NULL,
    reason TEXT,
    approved_at TEXT,
    expires_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(kind, entity_key)
);

CREATE TABLE suppressions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    entity_key TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    UNIQUE(rule_id, entity_key)
);

CREATE TABLE notification_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    finding_id INTEGER REFERENCES findings(id) ON DELETE SET NULL,
    scan_id INTEGER REFERENCES scan_runs(id) ON DELETE SET NULL,
    event_type TEXT,
    message_text TEXT NOT NULL,
    html_content TEXT NOT NULL,
    attachment_filename TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    next_attempt_at TEXT NOT NULL,
    last_error TEXT,
    created_at TEXT NOT NULL,
    delivered_at TEXT
);
CREATE INDEX idx_outbox_status_next ON notification_outbox(status, next_attempt_at);
CREATE INDEX idx_outbox_created ON notification_outbox(created_at DESC);

CREATE TABLE feed_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    source TEXT NOT NULL,
    status TEXT NOT NULL,
    last_attempt_at TEXT,
    last_success_at TEXT,
    advisory_count INTEGER NOT NULL DEFAULT 0,
    stale INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE app_health (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    agent_started_at TEXT,
    last_heartbeat_at TEXT,
    last_full_scan_at TEXT,
    last_port_scan_at TEXT,
    status TEXT NOT NULL,
    detail TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    entity_kind TEXT NOT NULL,
    entity_key TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX idx_audit_log_created ON audit_log(created_at DESC);
"#,
}];

/// Format a UTC timestamp for storage and lexicographic range comparisons.
pub fn ts(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Parse a stored UTC RFC 3339 timestamp.
pub fn parse_ts(value: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|parsed| parsed.with_timezone(&Utc))
        .map_err(|err| StorageError::InvalidInput(format!("invalid stored timestamp: {err}")))
}

fn now_text() -> String {
    ts(Utc::now())
}

impl Store {
    /// Open (creating if needed) the database at `path` and apply migrations.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        let mut store = Self {
            conn,
            path: Some(path.to_path_buf()),
        };
        store.configure()?;
        store.migrate()?;
        Ok(store)
    }

    /// Open an in-memory database with the same pragmas and migrations.
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let mut store = Self { conn, path: None };
        store.configure()?;
        store.migrate()?;
        Ok(store)
    }

    /// Path of the database file, when backed by a file.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Directory containing the database, or the current directory for memory DBs.
    pub fn data_dir(&self) -> PathBuf {
        self.path
            .as_deref()
            .and_then(Path::parent)
            .filter(|parent| !parent.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    fn configure(&mut self) -> Result<()> {
        self.conn.busy_timeout(Duration::from_secs(5))?;
        self.conn.execute_batch(
            "PRAGMA foreign_keys = ON; PRAGMA synchronous = NORMAL; PRAGMA temp_store = MEMORY;",
        )?;
        // WAL is appropriate for concurrent dashboard reads and single-writer scans.
        // In-memory databases report `memory`; that is expected and harmless.
        let _mode: String = self
            .conn
            .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
            .optional()?
            .unwrap_or_else(|| "memory".to_owned());
        Ok(())
    }

    fn migrate(&mut self) -> Result<()> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            );",
        )?;
        let mut applied = self.applied_migrations()?;
        for migration in MIGRATIONS {
            if applied.contains(&migration.version) {
                continue;
            }
            let tx = self.conn.transaction()?;
            tx.execute_batch(migration.sql)?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                rusqlite::params![migration.version, now_text()],
            )?;
            tx.pragma_update(None, "user_version", migration.version)?;
            tx.commit()?;
            applied.push(migration.version);
        }
        Ok(())
    }

    /// Schema versions already applied.
    pub fn applied_migrations(&self) -> Result<Vec<i64>> {
        let mut stmt = self
            .conn
            .prepare("SELECT version FROM schema_migrations ORDER BY version")?;
        let rows = stmt.query_map([], |row| row.get::<_, i64>(0))?;
        let mut versions = Vec::new();
        for row in rows {
            versions.push(row?);
        }
        Ok(versions)
    }

    /// Current SQLite `user_version`.
    pub fn schema_version(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .optional()?
            .unwrap_or(0))
    }
}

const FINDING_COLUMNS: &str = "id, fingerprint, rule_id, title, summary, severity, confidence, \
    source, entity_key, status, first_seen, last_seen, resolved_at, evidence_json, \
    remediation_json, risk_score, risk_factors_json, risk_confidence, incident_id, \
    correlation_key, last_notified_at, suppression_reason, suppressed_until";

fn row_to_finding(row: &Row<'_>) -> rusqlite::Result<FindingRecord> {
    let severity_text: String = row.get(5)?;
    let confidence_text: String = row.get(6)?;
    let status_text: String = row.get(9)?;
    let resolved_at_text: Option<String> = row.get(12)?;
    let evidence_json: String = row.get(13)?;
    let remediation_json: String = row.get(14)?;
    let risk_factors_json: String = row.get(16)?;
    let risk_confidence_text: String = row.get(17)?;
    let last_notified_text: Option<String> = row.get(20)?;
    let suppressed_until_text: Option<String> = row.get(22)?;

    Ok(FindingRecord {
        id: row.get(0)?,
        fingerprint: row.get(1)?,
        rule_id: row.get(2)?,
        title: row.get(3)?,
        summary: row.get(4)?,
        severity: parse_severity_sql(&severity_text, 5)?,
        confidence: parse_confidence(&confidence_text),
        source: row.get(7)?,
        entity_key: row.get(8)?,
        status: parse_finding_status(&status_text),
        first_seen: parse_ts_sql(&row.get::<_, String>(10)?, 10)?,
        last_seen: parse_ts_sql(&row.get::<_, String>(11)?, 11)?,
        resolved_at: resolved_at_text
            .as_deref()
            .map(|text| parse_ts_sql(text, 12))
            .transpose()?,
        evidence: parse_json_field(&evidence_json, 13)?,
        remediation: parse_json_field(&remediation_json, 14)?,
        risk_score: row.get::<_, i64>(15)?.clamp(0, 100) as u8,
        risk_factors: parse_json_field(&risk_factors_json, 16)?,
        risk_confidence: parse_confidence(&risk_confidence_text),
        incident_id: row.get(18)?,
        correlation_key: row.get(19)?,
        last_notified_at: last_notified_text
            .as_deref()
            .map(|text| parse_ts_sql(text, 20))
            .transpose()?,
        suppression_reason: row.get(21)?,
        suppressed_until: suppressed_until_text
            .as_deref()
            .map(|text| parse_ts_sql(text, 22))
            .transpose()?,
    })
}

fn parse_severity_sql(value: &str, column: usize) -> rusqlite::Result<Severity> {
    value.parse::<Severity>().map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, err)),
        )
    })
}

fn parse_ts_sql(value: &str, column: usize) -> rusqlite::Result<DateTime<Utc>> {
    parse_ts(value).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, err)),
        )
    })
}

fn parse_json_field<T: serde::de::DeserializeOwned>(
    raw: &str,
    column: usize,
) -> rusqlite::Result<T> {
    serde_json::from_str(raw)
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(column, Type::Text, Box::new(err)))
}

fn json_text<T: serde::Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value)
        .map_err(|err| StorageError::InvalidInput(format!("could not serialize JSON: {err}")))
}

fn value_from_text(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or(Value::String(raw.to_owned()))
}
