//! Baseline approvals and suppression records.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Result, StorageError, Store, parse_ts, parse_ts_sql, ts, value_from_text};

/// One approved baseline entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BaselineEntry {
    /// Baseline kind (for example `socket`).
    pub kind: String,
    /// Stable entity key.
    pub entity_key: String,
    /// Stored JSON metadata (for sockets: process name and bind scope).
    pub value: Value,
    /// How the entry was established (`initial_baseline`, `user_approval`).
    pub source: String,
    /// Optional approval reason.
    pub reason: Option<String>,
    /// Approval timestamp.
    pub approved_at: Option<DateTime<Utc>>,
    /// Expiry when present.
    pub expires_at: Option<DateTime<Utc>>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Summary of baseline entries for CLI output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineSummary {
    /// Baseline kind.
    pub kind: String,
    /// Number of approved baseline entries.
    pub entries: usize,
    /// Number created from the initial trusted baseline.
    pub initial_entries: usize,
    /// Number explicitly approved by the user.
    pub user_approved_entries: usize,
}

/// One suppression rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionEntry {
    /// Rule ID or `*` for all rules.
    pub rule_id: String,
    /// Entity key or `*` for all entities of the rule.
    pub entity_key: String,
    /// Required reason.
    pub reason: String,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Optional expiry.
    pub expires_at: Option<DateTime<Utc>>,
}

/// Whether a suppression entry is active at `now`.
pub fn suppression_is_active(entry: &SuppressionEntry, now: DateTime<Utc>) -> bool {
    entry.expires_at.is_none_or(|expiry| expiry > now)
}

impl Store {
    /// Whether a baseline of this kind has ever been established.
    pub fn baseline_exists(&self, kind: &str) -> Result<bool> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM baselines WHERE kind = ?1 AND approved = 1",
            params![kind],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// Approved baseline entries of a kind, ordered by entity key.
    pub fn baseline_entries(&self, kind: &str) -> Result<Vec<BaselineEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT kind, entity_key, value_json, source, reason, approved_at, expires_at,
                    created_at, updated_at
             FROM baselines WHERE kind = ?1 AND approved = 1 ORDER BY entity_key",
        )?;
        let rows = stmt.query_map(params![kind], |row| {
            let value_json: String = row.get(2)?;
            Ok(BaselineEntry {
                kind: row.get(0)?,
                entity_key: row.get(1)?,
                value: value_from_text(&value_json),
                source: row.get(3)?,
                reason: row.get(4)?,
                approved_at: row
                    .get::<_, Option<String>>(5)?
                    .as_deref()
                    .map(|text| parse_ts_sql(text, 5))
                    .transpose()?,
                expires_at: row
                    .get::<_, Option<String>>(6)?
                    .as_deref()
                    .map(|text| parse_ts_sql(text, 6))
                    .transpose()?,
                created_at: parse_ts_sql(&row.get::<_, String>(7)?, 7)?,
                updated_at: parse_ts_sql(&row.get::<_, String>(8)?, 8)?,
            })
        })?;
        let mut entries = Vec::new();
        for row in rows {
            entries.push(row?);
        }
        Ok(entries)
    }

    /// Map of approved entity keys to stored JSON metadata.
    pub fn baseline_value_map(&self, kind: &str) -> Result<HashMap<String, Value>> {
        Ok(self
            .baseline_entries(kind)?
            .into_iter()
            .map(|entry| (entry.entity_key, entry.value))
            .collect())
    }

    /// Summary counts for a baseline kind.
    pub fn baseline_summary(&self, kind: &str) -> Result<BaselineSummary> {
        let entries = self.baseline_entries(kind)?;
        let initial_entries = entries
            .iter()
            .filter(|entry| entry.source == "initial_baseline")
            .count();
        let user_approved_entries = entries
            .iter()
            .filter(|entry| entry.source == "user_approval")
            .count();
        Ok(BaselineSummary {
            kind: kind.to_owned(),
            entries: entries.len(),
            initial_entries,
            user_approved_entries,
        })
    }

    /// Establish the trusted initial baseline for a kind.
    ///
    /// Existing entries are never overwritten; re-running is idempotent. The
    /// insertion and audit row are committed atomically.
    pub fn create_initial_baseline(
        &mut self,
        kind: &str,
        entries: &[(String, Value)],
        source: &str,
        now: DateTime<Utc>,
    ) -> Result<usize> {
        if kind.trim().is_empty() {
            return Err(StorageError::InvalidInput(
                "baseline kind must not be empty".to_owned(),
            ));
        }
        let now_text = ts(now);
        let tx = self.conn.transaction()?;
        let mut inserted = 0usize;
        for (entity_key, value) in entries {
            if entity_key.trim().is_empty() {
                continue;
            }
            let value_json = super::json_text(value)?;
            let changed = tx.execute(
                "INSERT OR IGNORE INTO baselines
                 (kind, entity_key, value_json, approved, source, reason, approved_at, expires_at,
                  created_at, updated_at)
                 VALUES (?1, ?2, ?3, 1, ?4, 'trusted initial baseline', ?5, NULL, ?5, ?5)",
                params![kind, entity_key, value_json, source, now_text],
            )?;
            inserted += changed;
        }
        let detail = json!({
            "entries_provided": entries.len(),
            "entries_inserted": inserted,
            "source": source,
        });
        tx.execute(
            "INSERT INTO audit_log (event_type, entity_kind, entity_key, detail_json, created_at)
             VALUES ('baseline_created', 'baseline', ?1, ?2, ?3)",
            params![kind, super::json_text(&detail)?, now_text],
        )?;
        tx.commit()?;
        Ok(inserted)
    }

    /// Explicitly approve a baseline entry, recording an audit event.
    pub fn approve_baseline(
        &mut self,
        kind: &str,
        entity_key: &str,
        value: &Value,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<()> {
        if kind.trim().is_empty() {
            return Err(StorageError::InvalidInput(
                "baseline kind must not be empty".to_owned(),
            ));
        }
        if entity_key.trim().is_empty() {
            return Err(StorageError::InvalidInput(
                "baseline entity key must not be empty".to_owned(),
            ));
        }
        let reason = reason.trim();
        if reason.is_empty() {
            return Err(StorageError::InvalidInput(
                "approval reason must not be empty".to_owned(),
            ));
        }
        let now_text = ts(now);
        let value_json = super::json_text(value)?;
        let tx = self.conn.transaction()?;
        let previous: Option<String> = tx
            .query_row(
                "SELECT source FROM baselines WHERE kind = ?1 AND entity_key = ?2",
                params![kind, entity_key],
                |row| row.get(0),
            )
            .optional()?;
        tx.execute(
            "INSERT INTO baselines
             (kind, entity_key, value_json, approved, source, reason, approved_at, expires_at,
              created_at, updated_at)
             VALUES (?1, ?2, ?3, 1, 'user_approval', ?4, ?5, NULL, ?5, ?5)
             ON CONFLICT(kind, entity_key) DO UPDATE SET
                 value_json = excluded.value_json,
                 approved = 1,
                 source = 'user_approval',
                 reason = excluded.reason,
                 approved_at = excluded.approved_at,
                 expires_at = NULL,
                 updated_at = excluded.updated_at",
            params![kind, entity_key, value_json, reason, now_text],
        )?;
        let detail = json!({
            "previous_source": previous,
            "reason": reason,
            "value": value,
        });
        tx.execute(
            "INSERT INTO audit_log (event_type, entity_kind, entity_key, detail_json, created_at)
             VALUES ('baseline_approved', 'baseline', ?1, ?2, ?3)",
            params![
                format!("{kind}:{entity_key}"),
                super::json_text(&detail)?,
                now_text
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Add or update a suppression. Requires a reason and optional future expiry.
    /// Currently open findings matching the rule/entity are marked suppressed in
    /// the same transaction and a lifecycle event is recorded.
    pub fn add_suppression(
        &mut self,
        rule_id: &str,
        entity_key: &str,
        reason: &str,
        expires_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<usize> {
        let rule_id = rule_id.trim();
        let entity_key = entity_key.trim();
        let reason = reason.trim();
        if rule_id.is_empty() || rule_id.len() > 32 {
            return Err(StorageError::InvalidInput(
                "suppression rule id must be 1-32 characters".to_owned(),
            ));
        }
        if entity_key.is_empty() || entity_key.len() > 512 {
            return Err(StorageError::InvalidInput(
                "suppression entity key must be 1-512 characters".to_owned(),
            ));
        }
        if reason.is_empty() || reason.chars().count() > 512 {
            return Err(StorageError::InvalidInput(
                "suppression reason must be 1-512 characters".to_owned(),
            ));
        }
        if let Some(expiry) = expires_at {
            if expiry <= now {
                return Err(StorageError::InvalidInput(
                    "suppression expiry must be in the future".to_owned(),
                ));
            }
        }
        let now_text = ts(now);
        let expires_text = expires_at.map(ts);
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO suppressions (rule_id, entity_key, reason, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(rule_id, entity_key) DO UPDATE SET
                 reason = excluded.reason,
                 created_at = excluded.created_at,
                 expires_at = excluded.expires_at",
            params![rule_id, entity_key, reason, now_text, expires_text],
        )?;

        let matching: Vec<(i64, String)> = {
            let mut stmt = tx.prepare(
                "SELECT id, severity FROM findings
                 WHERE (rule_id = ?1 OR ?1 = '*')
                   AND (entity_key = ?2 OR ?2 = '*')
                   AND status IN ('new', 'open')",
            )?;
            let rows = stmt.query_map(params![rule_id, entity_key], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })?;
            let mut ids = Vec::new();
            for row in rows {
                ids.push(row?);
            }
            ids
        };
        let affected = matching.len();
        for (finding_id, severity) in matching {
            tx.execute(
                "UPDATE findings
                 SET status = 'suppressed', suppression_reason = ?1, suppressed_until = ?2,
                     updated_at = ?3
                 WHERE id = ?4",
                params![reason, expires_text, now_text, finding_id],
            )?;
            tx.execute(
                "INSERT INTO finding_events
                 (finding_id, scan_id, event_type, from_severity, to_severity, summary, detail_json, created_at)
                 VALUES (?1, NULL, 'suppressed', ?2, ?2, ?3, ?4, ?5)",
                params![
                    finding_id,
                    severity,
                    format!("Finding suppressed by explicit user action: {reason}"),
                    super::json_text(&json!({ "reason": reason, "expires_at": expires_text }))?,
                    now_text
                ],
            )?;
        }
        let detail = json!({
            "reason": reason,
            "expires_at": expires_text,
            "findings_suppressed": affected,
        });
        tx.execute(
            "INSERT INTO audit_log (event_type, entity_kind, entity_key, detail_json, created_at)
             VALUES ('suppression_added', 'suppression', ?1, ?2, ?3)",
            params![
                format!("{rule_id}:{entity_key}"),
                super::json_text(&detail)?,
                now_text
            ],
        )?;
        tx.commit()?;
        Ok(affected)
    }

    /// Active suppression for a rule/entity pair at `now`, preferring an
    /// entity-specific rule over a rule-wide wildcard.
    pub fn active_suppression(
        &self,
        rule_id: &str,
        entity_key: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<SuppressionEntry>> {
        let now_text = ts(now);
        let entry = self
            .conn
            .query_row(
                "SELECT rule_id, entity_key, reason, created_at, expires_at
                 FROM suppressions
                 WHERE (rule_id = ?1 OR rule_id = '*')
                   AND (entity_key = ?2 OR entity_key = '*')
                   AND (expires_at IS NULL OR expires_at > ?3)
                 ORDER BY CASE WHEN rule_id = '*' THEN 1 ELSE 0 END,
                          CASE WHEN entity_key = '*' THEN 1 ELSE 0 END,
                          created_at DESC
                 LIMIT 1",
                params![rule_id, entity_key, now_text],
                |row| {
                    Ok(SuppressionEntry {
                        rule_id: row.get(0)?,
                        entity_key: row.get(1)?,
                        reason: row.get(2)?,
                        created_at: parse_ts_sql(&row.get::<_, String>(3)?, 3)?,
                        expires_at: row
                            .get::<_, Option<String>>(4)?
                            .as_deref()
                            .map(|text| parse_ts_sql(text, 4))
                            .transpose()?,
                    })
                },
            )
            .optional()?;
        Ok(entry)
    }

    /// List suppression rules, optionally including expired ones.
    pub fn suppressions(
        &self,
        include_expired: bool,
        now: DateTime<Utc>,
    ) -> Result<Vec<SuppressionEntry>> {
        let now_text = ts(now);
        let mut stmt = if include_expired {
            self.conn.prepare(
                "SELECT rule_id, entity_key, reason, created_at, expires_at
                 FROM suppressions ORDER BY created_at DESC",
            )?
        } else {
            self.conn.prepare(
                "SELECT rule_id, entity_key, reason, created_at, expires_at
                 FROM suppressions
                 WHERE expires_at IS NULL OR expires_at > ?1
                 ORDER BY created_at DESC",
            )?
        };
        let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<SuppressionEntry> {
            Ok(SuppressionEntry {
                rule_id: row.get(0)?,
                entity_key: row.get(1)?,
                reason: row.get(2)?,
                created_at: parse_ts_sql(&row.get::<_, String>(3)?, 3)?,
                expires_at: row
                    .get::<_, Option<String>>(4)?
                    .as_deref()
                    .map(|text| parse_ts_sql(text, 4))
                    .transpose()?,
            })
        };
        let mut entries = Vec::new();
        if include_expired {
            for row in stmt.query_map([], map_row)? {
                entries.push(row?);
            }
        } else {
            for row in stmt.query_map(params![now_text], map_row)? {
                entries.push(row?);
            }
        }
        Ok(entries)
    }

    /// Remove a suppression rule. Returns whether a row was deleted.
    pub fn remove_suppression(
        &mut self,
        rule_id: &str,
        entity_key: &str,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        let tx = self.conn.transaction()?;
        let affected = tx.execute(
            "DELETE FROM suppressions WHERE rule_id = ?1 AND entity_key = ?2",
            params![rule_id, entity_key],
        )?;
        if affected > 0 {
            tx.execute(
                "INSERT INTO audit_log (event_type, entity_kind, entity_key, detail_json, created_at)
                 VALUES ('suppression_removed', 'suppression', ?1, '{}', ?2)",
                params![format!("{rule_id}:{entity_key}"), ts(now)],
            )?;
        }
        tx.commit()?;
        Ok(affected > 0)
    }
}

// Keep `parse_ts` referenced in builds where optional-ts helpers are compiled out.
#[allow(dead_code)]
fn _parse_ts_reference(value: &str) -> Result<DateTime<Utc>> {
    parse_ts(value)
}
