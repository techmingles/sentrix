//! Scan runs, collector coverage, observations, health, feed state, audit log,
//! and retention cleanup.

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Result, StorageError, Store, parse_ts, parse_ts_sql, ts, value_from_text};
use crate::model::{CollectorError, CollectorStatus, Platform, ScanKind, ScanRunStatus};

/// Persisted scan run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanRun {
    /// Database ID.
    pub id: i64,
    /// Scan kind.
    pub kind: ScanKind,
    /// Scan profile (`full`, `ports`, `processes`, or `security`).
    pub profile: String,
    /// Start timestamp in UTC.
    pub started_at: DateTime<Utc>,
    /// Finish timestamp in UTC; `None` means the run did not finish cleanly.
    pub finished_at: Option<DateTime<Utc>>,
    /// Terminal status (unfinished runs are stored as failed).
    pub status: ScanRunStatus,
    /// Device label at scan time.
    pub device_label: String,
    /// Platform label.
    pub platform: Platform,
    /// OS name when collected.
    pub os_name: Option<String>,
    /// OS version when collected.
    pub os_version: Option<String>,
    /// Number of enabled collectors attempted.
    pub coverage_total: u32,
    /// Number of enabled collectors that fully succeeded.
    pub coverage_success: u32,
    /// Human-readable summary.
    pub summary: Option<String>,
}

/// Persisted collector run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorRun {
    /// Database ID.
    pub id: i64,
    /// Scan ID.
    pub scan_id: i64,
    /// Collector name.
    pub collector: String,
    /// Coverage status.
    pub status: CollectorStatus,
    /// Start timestamp.
    pub started_at: DateTime<Utc>,
    /// Finish timestamp.
    pub finished_at: DateTime<Utc>,
    /// Number of items returned (when applicable).
    pub item_count: u32,
    /// Bounded error entries.
    pub errors: Vec<CollectorError>,
}

/// Persisted observation snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ObservationRecord {
    /// Database ID.
    pub id: i64,
    /// Scan that produced this observation.
    pub scan_id: Option<i64>,
    /// Observation kind (for example `sockets`, `software`, `firewall`).
    pub kind: String,
    /// Entity key (usually `snapshot`).
    pub entity_key: String,
    /// JSON payload.
    pub data: Value,
    /// Observation timestamp in UTC.
    pub observed_at: DateTime<Utc>,
}

/// Persisted feed metadata for vulnerability matching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedState {
    /// Feed source label (never contains credentials or URLs with secrets).
    pub source: String,
    /// Status label (`fresh`, `stale`, `unavailable`, `offline_cache`, `never_updated`).
    pub status: String,
    /// Last attempt timestamp.
    pub last_attempt_at: Option<DateTime<Utc>>,
    /// Last successful load timestamp.
    pub last_success_at: Option<DateTime<Utc>>,
    /// Number of advisories in the last successful load.
    pub advisory_count: u32,
    /// Whether cached data is stale.
    pub stale: bool,
    /// Sanitized error summary.
    pub error: Option<String>,
    /// Row update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Persisted agent health/heartbeat record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthRecord {
    /// Agent start timestamp.
    pub agent_started_at: Option<DateTime<Utc>>,
    /// Last heartbeat timestamp.
    pub last_heartbeat_at: Option<DateTime<Utc>>,
    /// Last completed full scan timestamp.
    pub last_full_scan_at: Option<DateTime<Utc>>,
    /// Last completed listening-port scan timestamp.
    pub last_port_scan_at: Option<DateTime<Utc>>,
    /// Status label (`running`, `degraded`, `stopping`, `stopped`).
    pub status: String,
    /// Optional detail.
    pub detail: Option<String>,
    /// Row update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Baseline/approval/suppression audit entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Database ID.
    pub id: i64,
    /// Event type (`baseline_created`, `baseline_approved`, `suppression_added`, ...).
    pub event_type: String,
    /// Entity kind.
    pub entity_kind: String,
    /// Entity key.
    pub entity_key: String,
    /// JSON detail.
    pub detail: Value,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Result of retention cleanup.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupReport {
    /// Whether this was a dry run.
    pub dry_run: bool,
    /// Observations older than the cutoff.
    pub observations_deleted: u64,
    /// Scan runs older than the cutoff.
    pub scans_deleted: u64,
    /// Resolved findings older than the cutoff.
    pub resolved_findings_deleted: u64,
    /// Delivered outbox rows older than the cutoff.
    pub delivered_outbox_deleted: u64,
    /// Audit rows older than the cutoff.
    pub audit_deleted: u64,
}

impl Store {
    /// Insert a scan run. Unfinished runs are stored as `failed` so an
    /// interrupted scan can never be mistaken for success.
    pub fn start_scan(
        &mut self,
        kind: ScanKind,
        started_at: DateTime<Utc>,
        profile: &str,
        device_label: &str,
        platform: Platform,
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO scan_runs
             (kind, profile, started_at, finished_at, status, device_label, platform, summary)
             VALUES (?1, ?2, ?3, NULL, 'failed', ?4, ?5, 'scan in progress or interrupted')",
            params![
                kind.as_str(),
                profile,
                ts(started_at),
                device_label,
                platform.as_str()
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Mark a scan run finished with its terminal status and coverage.
    #[allow(clippy::too_many_arguments)]
    pub fn finish_scan(
        &mut self,
        scan_id: i64,
        finished_at: DateTime<Utc>,
        status: ScanRunStatus,
        coverage_total: u32,
        coverage_success: u32,
        os_name: Option<&str>,
        os_version: Option<&str>,
        summary: &str,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE scan_runs
             SET finished_at = ?1, status = ?2, coverage_total = ?3, coverage_success = ?4,
                 os_name = ?5, os_version = ?6, summary = ?7
             WHERE id = ?8",
            params![
                ts(finished_at),
                status.as_str(),
                coverage_total,
                coverage_success,
                os_name,
                os_version,
                summary,
                scan_id
            ],
        )?;
        Ok(())
    }

    /// Mark any unfinished scans as failed (called at agent startup).
    pub fn mark_interrupted_scans(&mut self, now: DateTime<Utc>) -> Result<usize> {
        let changed = self.conn.execute(
            "UPDATE scan_runs
             SET finished_at = ?1, status = 'failed',
                 summary = 'scan was interrupted before completion'
             WHERE finished_at IS NULL",
            params![ts(now)],
        )?;
        Ok(changed)
    }

    /// Record one collector's coverage result.
    #[allow(clippy::too_many_arguments)]
    pub fn record_collector_run(
        &mut self,
        scan_id: i64,
        collector: &str,
        status: CollectorStatus,
        started_at: DateTime<Utc>,
        finished_at: DateTime<Utc>,
        item_count: u32,
        errors: &[CollectorError],
    ) -> Result<()> {
        let errors_json = super::json_text(&errors)?;
        self.conn.execute(
            "INSERT INTO collector_runs
             (scan_id, collector, status, started_at, finished_at, item_count, errors_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                scan_id,
                collector,
                status.as_str(),
                ts(started_at),
                ts(finished_at),
                item_count,
                errors_json
            ],
        )?;
        Ok(())
    }

    /// Insert one observation row.
    pub fn record_observation(
        &mut self,
        scan_id: Option<i64>,
        kind: &str,
        entity_key: &str,
        data: &Value,
        observed_at: DateTime<Utc>,
    ) -> Result<()> {
        let data_json = super::json_text(data)?;
        self.conn.execute(
            "INSERT INTO observations (scan_id, kind, entity_key, data_json, observed_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![scan_id, kind, entity_key, data_json, ts(observed_at)],
        )?;
        Ok(())
    }

    /// Latest observation of a kind/entity pair.
    pub fn latest_observation(
        &self,
        kind: &str,
        entity_key: &str,
    ) -> Result<Option<ObservationRecord>> {
        let record = self
            .conn
            .query_row(
                "SELECT id, scan_id, kind, entity_key, data_json, observed_at
                 FROM observations
                 WHERE kind = ?1 AND entity_key = ?2
                 ORDER BY observed_at DESC, id DESC
                 LIMIT 1",
                params![kind, entity_key],
                |row| {
                    let data_json: String = row.get(4)?;
                    Ok(ObservationRecord {
                        id: row.get(0)?,
                        scan_id: row.get(1)?,
                        kind: row.get(2)?,
                        entity_key: row.get(3)?,
                        data: value_from_text(&data_json),
                        observed_at: parse_ts_sql(&row.get::<_, String>(5)?, 5)?,
                    })
                },
            )
            .optional()?;
        Ok(record)
    }

    /// Latest scan row, if any.
    pub fn latest_scan(&self) -> Result<Option<ScanRun>> {
        self.scans(1).map(|mut scans| scans.pop())
    }

    /// Latest scan of one of the given kinds.
    pub fn latest_scan_of_kinds(&self, kinds: &[ScanKind]) -> Result<Option<ScanRun>> {
        if kinds.is_empty() {
            return Ok(None);
        }
        let mut scans = self.scans(500)?;
        Ok(scans
            .drain(..)
            .find(|scan| scan.finished_at.is_some() && kinds.contains(&scan.kind)))
    }

    /// Most recent scans, newest first, bounded to 1–500.
    pub fn scans(&self, limit: u32) -> Result<Vec<ScanRun>> {
        let limit = limit.clamp(1, 500);
        let mut stmt = self.conn.prepare(
            "SELECT id, kind, profile, started_at, finished_at, status, device_label, platform,
                    os_name, os_version, coverage_total, coverage_success, summary
             FROM scan_runs ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], scan_from_row)?;
        let mut scans = Vec::new();
        for row in rows {
            scans.push(row?);
        }
        Ok(scans)
    }

    /// Look up a scan by ID.
    pub fn scan_by_id(&self, scan_id: i64) -> Result<Option<ScanRun>> {
        let scan = self
            .conn
            .query_row(
                "SELECT id, kind, profile, started_at, finished_at, status, device_label, platform,
                        os_name, os_version, coverage_total, coverage_success, summary
                 FROM scan_runs WHERE id = ?1",
                params![scan_id],
                scan_from_row,
            )
            .optional()?;
        Ok(scan)
    }

    /// Collector runs belonging to a scan, ordered by ID.
    pub fn collector_runs(&self, scan_id: i64) -> Result<Vec<CollectorRun>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, scan_id, collector, status, started_at, finished_at, item_count, errors_json
             FROM collector_runs WHERE scan_id = ?1 ORDER BY id",
        )?;
        let rows = stmt.query_map(params![scan_id], |row| {
            let status_text: String = row.get(3)?;
            let status = status_text.parse::<CollectorStatus>().map_err(|err| {
                rusqlite::Error::FromSqlConversionFailure(
                    3,
                    rusqlite::types::Type::Text,
                    Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, err)),
                )
            })?;
            let errors_json: String = row.get(7)?;
            Ok(CollectorRun {
                id: row.get(0)?,
                scan_id: row.get(1)?,
                collector: row.get(2)?,
                status,
                started_at: parse_ts_sql(&row.get::<_, String>(4)?, 4)?,
                finished_at: parse_ts_sql(&row.get::<_, String>(5)?, 5)?,
                item_count: row.get::<_, i64>(6)?.clamp(0, u32::MAX as i64) as u32,
                errors: super::parse_json_field(&errors_json, 7)?,
            })
        })?;
        let mut runs = Vec::new();
        for row in rows {
            runs.push(row?);
        }
        Ok(runs)
    }

    /// Append an audit entry (baseline, suppression, cleanup actions).
    pub fn record_audit(
        &mut self,
        event_type: &str,
        entity_kind: &str,
        entity_key: &str,
        detail: &Value,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let detail_json = super::json_text(detail)?;
        self.conn.execute(
            "INSERT INTO audit_log (event_type, entity_kind, entity_key, detail_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![event_type, entity_kind, entity_key, detail_json, ts(now)],
        )?;
        Ok(())
    }

    /// Recent audit entries, newest first.
    pub fn audit_entries(&self, limit: u32) -> Result<Vec<AuditEntry>> {
        let limit = limit.clamp(1, 500);
        let mut stmt = self.conn.prepare(
            "SELECT id, event_type, entity_kind, entity_key, detail_json, created_at
             FROM audit_log ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |row| {
            let detail_json: String = row.get(4)?;
            Ok(AuditEntry {
                id: row.get(0)?,
                event_type: row.get(1)?,
                entity_kind: row.get(2)?,
                entity_key: row.get(3)?,
                detail: value_from_text(&detail_json),
                created_at: parse_ts_sql(&row.get::<_, String>(5)?, 5)?,
            })
        })?;
        let mut entries = Vec::new();
        for row in rows {
            entries.push(row?);
        }
        Ok(entries)
    }

    /// Initialize/refresh the agent health row at startup.
    pub fn start_health(
        &mut self,
        started_at: DateTime<Utc>,
        status: &str,
        detail: Option<&str>,
    ) -> Result<()> {
        let now = ts(started_at);
        self.conn.execute(
            "INSERT INTO app_health
             (id, agent_started_at, last_heartbeat_at, status, detail, updated_at)
             VALUES (1, ?1, ?1, ?2, ?3, ?1)
             ON CONFLICT(id) DO UPDATE SET
                 last_heartbeat_at = excluded.last_heartbeat_at,
                 status = excluded.status,
                 detail = excluded.detail,
                 updated_at = excluded.updated_at",
            params![now, status, detail],
        )?;
        Ok(())
    }

    /// Update heartbeat status and detail.
    pub fn heartbeat(
        &mut self,
        now: DateTime<Utc>,
        status: &str,
        detail: Option<&str>,
    ) -> Result<()> {
        let now_text = ts(now);
        self.conn.execute(
            "INSERT INTO app_health
             (id, agent_started_at, last_heartbeat_at, status, detail, updated_at)
             VALUES (1, ?1, ?1, ?2, ?3, ?1)
             ON CONFLICT(id) DO UPDATE SET
                 last_heartbeat_at = excluded.last_heartbeat_at,
                 status = excluded.status,
                 detail = excluded.detail,
                 updated_at = excluded.updated_at",
            params![now_text, status, detail],
        )?;
        Ok(())
    }

    /// Record completion of a full scan (success or partial).
    pub fn record_full_scan_finished(
        &mut self,
        now: DateTime<Utc>,
        scan_status: &str,
    ) -> Result<()> {
        let now_text = ts(now);
        let health_status = if scan_status == "success" {
            "running"
        } else {
            "degraded"
        };
        self.conn.execute(
            "INSERT INTO app_health
             (id, agent_started_at, last_heartbeat_at, last_full_scan_at, status, detail, updated_at)
             VALUES (1, ?1, ?1, ?1, ?2, ?3, ?1)
             ON CONFLICT(id) DO UPDATE SET
                 last_heartbeat_at = excluded.last_heartbeat_at,
                 last_full_scan_at = excluded.last_full_scan_at,
                 status = excluded.status,
                 detail = excluded.detail,
                 updated_at = excluded.updated_at",
            params![
                now_text,
                health_status,
                format!("last full scan status: {scan_status}")
            ],
        )?;
        Ok(())
    }

    /// Record completion of a listening-port scan.
    pub fn record_port_scan_finished(&mut self, now: DateTime<Utc>) -> Result<()> {
        let now_text = ts(now);
        self.conn.execute(
            "UPDATE app_health SET last_port_scan_at = ?1, last_heartbeat_at = ?1, updated_at = ?1
             WHERE id = 1",
            params![now_text],
        )?;
        Ok(())
    }

    /// Read the health row.
    pub fn health(&self) -> Result<Option<HealthRecord>> {
        let record = self
            .conn
            .query_row(
                "SELECT agent_started_at, last_heartbeat_at, last_full_scan_at, last_port_scan_at,
                        status, detail, updated_at
                 FROM app_health WHERE id = 1",
                [],
                |row| {
                    let parse_opt =
                        |value: Option<String>,
                         column: usize|
                         -> rusqlite::Result<Option<DateTime<Utc>>> {
                            value
                                .as_deref()
                                .map(|text| parse_ts_sql(text, column))
                                .transpose()
                        };
                    Ok(HealthRecord {
                        agent_started_at: parse_opt(row.get(0)?, 0)?,
                        last_heartbeat_at: parse_opt(row.get(1)?, 1)?,
                        last_full_scan_at: parse_opt(row.get(2)?, 2)?,
                        last_port_scan_at: parse_opt(row.get(3)?, 3)?,
                        status: row.get(4)?,
                        detail: row.get(5)?,
                        updated_at: parse_ts_sql(&row.get::<_, String>(6)?, 6)?,
                    })
                },
            )
            .optional()?;
        Ok(record)
    }

    /// Insert or update the single feed-state row.
    pub fn save_feed_state(&mut self, state: &FeedState) -> Result<()> {
        self.conn.execute(
            "INSERT INTO feed_state
             (id, source, status, last_attempt_at, last_success_at, advisory_count, stale, error, updated_at)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                 source = excluded.source,
                 status = excluded.status,
                 last_attempt_at = excluded.last_attempt_at,
                 last_success_at = excluded.last_success_at,
                 advisory_count = excluded.advisory_count,
                 stale = excluded.stale,
                 error = excluded.error,
                 updated_at = excluded.updated_at",
            params![
                state.source,
                state.status,
                state.last_attempt_at.map(ts),
                state.last_success_at.map(ts),
                state.advisory_count,
                i64::from(state.stale),
                state.error,
                ts(state.updated_at)
            ],
        )?;
        Ok(())
    }

    /// Read the feed-state row.
    pub fn feed_state(&self) -> Result<Option<FeedState>> {
        let record = self
            .conn
            .query_row(
                "SELECT source, status, last_attempt_at, last_success_at, advisory_count, stale,
                        error, updated_at FROM feed_state WHERE id = 1",
                [],
                |row| {
                    let parse_opt =
                        |value: Option<String>,
                         column: usize|
                         -> rusqlite::Result<Option<DateTime<Utc>>> {
                            value
                                .as_deref()
                                .map(|text| parse_ts_sql(text, column))
                                .transpose()
                        };
                    Ok(FeedState {
                        source: row.get(0)?,
                        status: row.get(1)?,
                        last_attempt_at: parse_opt(row.get(2)?, 2)?,
                        last_success_at: parse_opt(row.get(3)?, 3)?,
                        advisory_count: row.get::<_, i64>(4)?.clamp(0, u32::MAX as i64) as u32,
                        stale: row.get::<_, i64>(5)? != 0,
                        error: row.get(6)?,
                        updated_at: parse_ts_sql(&row.get::<_, String>(7)?, 7)?,
                    })
                },
            )
            .optional()?;
        Ok(record)
    }

    /// Retention cleanup. With `dry_run = true` the transaction is rolled back
    /// and only counts are returned.
    pub fn cleanup(
        &mut self,
        retention_days: u32,
        now: DateTime<Utc>,
        dry_run: bool,
    ) -> Result<CleanupReport> {
        if retention_days == 0 {
            return Err(StorageError::InvalidInput(
                "retention_days must be at least 1".to_owned(),
            ));
        }
        let cutoff = now - ChronoDuration::days(i64::from(retention_days));
        let cutoff_text = ts(cutoff);
        let tx = self.conn.transaction()?;

        let count = |sql: &str| -> rusqlite::Result<u64> {
            tx.query_row(sql, params![cutoff_text], |row| row.get::<_, i64>(0))
                .map(|value| value.max(0) as u64)
        };
        let report = CleanupReport {
            dry_run,
            observations_deleted: count(
                "SELECT COUNT(*) FROM observations WHERE observed_at < ?1",
            )?,
            scans_deleted: count("SELECT COUNT(*) FROM scan_runs WHERE started_at < ?1")?,
            resolved_findings_deleted: count(
                "SELECT COUNT(*) FROM findings
                 WHERE status = 'resolved' AND resolved_at IS NOT NULL AND resolved_at < ?1",
            )?,
            delivered_outbox_deleted: count(
                "SELECT COUNT(*) FROM notification_outbox
                 WHERE status = 'delivered' AND delivered_at IS NOT NULL AND delivered_at < ?1",
            )?,
            audit_deleted: count("SELECT COUNT(*) FROM audit_log WHERE created_at < ?1")?,
        };

        if !dry_run {
            tx.execute(
                "DELETE FROM observations WHERE observed_at < ?1",
                params![cutoff_text],
            )?;
            tx.execute(
                "DELETE FROM notification_outbox
                 WHERE status = 'delivered' AND delivered_at IS NOT NULL AND delivered_at < ?1",
                params![cutoff_text],
            )?;
            tx.execute(
                "DELETE FROM findings
                 WHERE status = 'resolved' AND resolved_at IS NOT NULL AND resolved_at < ?1",
                params![cutoff_text],
            )?;
            // Cascades collector_runs and any remaining observations for old scans.
            tx.execute(
                "DELETE FROM scan_runs WHERE started_at < ?1",
                params![cutoff_text],
            )?;
            tx.execute(
                "DELETE FROM audit_log WHERE created_at < ?1",
                params![cutoff_text],
            )?;
            let detail = serde_json::json!({
                "retention_days": retention_days,
                "cutoff": cutoff_text,
                "observations_deleted": report.observations_deleted,
                "scans_deleted": report.scans_deleted,
                "resolved_findings_deleted": report.resolved_findings_deleted,
                "delivered_outbox_deleted": report.delivered_outbox_deleted,
                "audit_deleted": report.audit_deleted,
            });
            let detail_json = super::json_text(&detail)?;
            tx.execute(
                "INSERT INTO audit_log (event_type, entity_kind, entity_key, detail_json, created_at)
                 VALUES ('retention_cleanup', 'database', 'retention', ?1, ?2)",
                params![detail_json, ts(now)],
            )?;
            tx.commit()?;
        }
        // When dry_run is true the transaction is dropped and rolled back.
        Ok(report)
    }
}

fn scan_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ScanRun> {
    let kind_text: String = row.get(1)?;
    let status_text: String = row.get(5)?;
    let platform_text: String = row.get(7)?;
    Ok(ScanRun {
        id: row.get(0)?,
        kind: kind_text.parse::<ScanKind>().map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(
                1,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, err)),
            )
        })?,
        profile: row.get(2)?,
        started_at: parse_ts_sql(&row.get::<_, String>(3)?, 3)?,
        finished_at: row
            .get::<_, Option<String>>(4)?
            .as_deref()
            .map(|text| parse_ts_sql(text, 4))
            .transpose()?,
        status: status_text.parse::<ScanRunStatus>().map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(
                5,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, err)),
            )
        })?,
        device_label: row.get(6)?,
        platform: platform_text
            .parse::<Platform>()
            .unwrap_or(Platform::Unknown),
        os_name: row.get(8)?,
        os_version: row.get(9)?,
        coverage_total: row.get::<_, i64>(10)?.clamp(0, u32::MAX as i64) as u32,
        coverage_success: row.get::<_, i64>(11)?.clamp(0, u32::MAX as i64) as u32,
        summary: row.get(12)?,
    })
}

/// Helper for tests and callers that need to parse a stored timestamp.
#[allow(dead_code)]
pub fn parse_optional_ts(value: Option<&str>) -> Result<Option<DateTime<Utc>>> {
    value.map(parse_ts).transpose()
}
