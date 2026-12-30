//! Notification outbox persistence and delivery-state transitions.

use chrono::{DateTime, Utc};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use super::{Result, Store, parse_ts_sql, ts};

/// Maximum characters retained for a sanitized delivery error.
pub const MAX_OUTBOX_ERROR_CHARS: usize = 500;

/// Persisted notification job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxJob {
    /// Database ID.
    pub id: i64,
    /// Job kind (`incident`, `hourly_summary`, `reminder`, `manual`).
    pub kind: String,
    /// Related finding ID when applicable.
    pub finding_id: Option<i64>,
    /// Related scan ID when applicable.
    pub scan_id: Option<i64>,
    /// Lifecycle event type when applicable.
    pub event_type: Option<String>,
    /// Plain-text Telegram message (no dashboard URL).
    pub message_text: String,
    /// Standalone HTML attachment content.
    pub html_content: String,
    /// Safe attachment filename.
    pub attachment_filename: String,
    /// `pending`, `delivered`, or `failed`.
    pub status: String,
    /// Delivery attempts made so far.
    pub attempts: u32,
    /// Maximum delivery attempts before permanent failure.
    pub max_attempts: u32,
    /// Earliest next delivery attempt.
    pub next_attempt_at: DateTime<Utc>,
    /// Sanitized last error; never contains secrets.
    pub last_error: Option<String>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Delivery timestamp; set only after both message and document succeed.
    pub delivered_at: Option<DateTime<Utc>>,
}

/// Outbox counts by status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxCounts {
    /// Pending (including retry-scheduled) jobs.
    pub pending: u64,
    /// Delivered jobs.
    pub delivered: u64,
    /// Permanently failed jobs.
    pub failed: u64,
}

impl OutboxJob {
    /// Whether this job is still eligible for a retry.
    pub fn is_retryable(&self) -> bool {
        self.status == "pending" && self.attempts < self.max_attempts
    }
}

impl Store {
    /// Insert a summary/manual outbox job in its own transaction.
    pub fn enqueue_summary_outbox(
        &mut self,
        kind: &str,
        scan_id: Option<i64>,
        message_text: &str,
        html_content: &str,
        attachment_filename: &str,
        now: DateTime<Utc>,
    ) -> Result<i64> {
        let now_text = ts(now);
        self.conn.execute(
            "INSERT INTO notification_outbox
             (kind, finding_id, scan_id, event_type, message_text, html_content,
              attachment_filename, status, attempts, max_attempts, next_attempt_at, last_error,
              created_at, delivered_at)
             VALUES (?1, NULL, ?2, NULL, ?3, ?4, ?5, 'pending', 0, 5, ?6, NULL, ?6, NULL)",
            params![
                kind,
                scan_id,
                message_text,
                html_content,
                attachment_filename,
                now_text
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Pending jobs whose retry time has arrived.
    pub fn pending_outbox(&self, now: DateTime<Utc>, limit: u32) -> Result<Vec<OutboxJob>> {
        let limit = limit.clamp(1, 100);
        let mut stmt = self.conn.prepare(
            "SELECT id, kind, finding_id, scan_id, event_type, message_text, html_content,
                    attachment_filename, status, attempts, max_attempts, next_attempt_at,
                    last_error, created_at, delivered_at
             FROM notification_outbox
             WHERE status = 'pending' AND next_attempt_at <= ?1
             ORDER BY id LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![ts(now), limit], outbox_from_row)?;
        let mut jobs = Vec::new();
        for row in rows {
            jobs.push(row?);
        }
        Ok(jobs)
    }

    /// Most recent outbox jobs, newest first.
    pub fn outbox_jobs(&self, limit: u32) -> Result<Vec<OutboxJob>> {
        let limit = limit.clamp(1, 500);
        let mut stmt = self.conn.prepare(
            "SELECT id, kind, finding_id, scan_id, event_type, message_text, html_content,
                    attachment_filename, status, attempts, max_attempts, next_attempt_at,
                    last_error, created_at, delivered_at
             FROM notification_outbox ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], outbox_from_row)?;
        let mut jobs = Vec::new();
        for row in rows {
            jobs.push(row?);
        }
        Ok(jobs)
    }

    /// Look up a single outbox job.
    pub fn outbox_job(&self, id: i64) -> Result<Option<OutboxJob>> {
        let job = self
            .conn
            .query_row(
                "SELECT id, kind, finding_id, scan_id, event_type, message_text, html_content,
                        attachment_filename, status, attempts, max_attempts, next_attempt_at,
                        last_error, created_at, delivered_at
                 FROM notification_outbox WHERE id = ?1",
                params![id],
                outbox_from_row,
            )
            .optional()?;
        Ok(job)
    }

    /// Mark a job delivered. Callers must invoke this only after both the text
    /// message and HTML document were accepted by Telegram.
    pub fn mark_outbox_delivered(&mut self, id: i64, now: DateTime<Utc>) -> Result<()> {
        self.conn.execute(
            "UPDATE notification_outbox
             SET status = 'delivered', delivered_at = ?1, last_error = NULL
             WHERE id = ?2",
            params![ts(now), id],
        )?;
        Ok(())
    }

    /// Record a failed delivery attempt and schedule a retry or permanent failure.
    ///
    /// Returns the resulting status (`pending` or `failed`).
    pub fn record_outbox_failure(
        &mut self,
        id: i64,
        next_attempt_at: DateTime<Utc>,
        error: &str,
        permanent: bool,
    ) -> Result<String> {
        let bounded_error: String = error.chars().take(MAX_OUTBOX_ERROR_CHARS).collect();
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE notification_outbox
             SET attempts = attempts + 1,
                 last_error = ?1,
                 next_attempt_at = ?2,
                 status = CASE
                     WHEN ?3 = 1 OR attempts + 1 >= max_attempts THEN 'failed'
                     ELSE 'pending'
                 END
             WHERE id = ?4",
            params![bounded_error, ts(next_attempt_at), i64::from(permanent), id],
        )?;
        let status: String = tx.query_row(
            "SELECT status FROM notification_outbox WHERE id = ?1",
            params![id],
            |row| row.get(0),
        )?;
        tx.commit()?;
        Ok(status)
    }

    /// Outbox counts by status.
    pub fn outbox_counts(&self) -> Result<OutboxCounts> {
        let mut counts = OutboxCounts::default();
        let mut stmt = self
            .conn
            .prepare("SELECT status, COUNT(*) FROM notification_outbox GROUP BY status")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (status, count) = row?;
            let count = count.max(0) as u64;
            match status.as_str() {
                "pending" => counts.pending = count,
                "delivered" => counts.delivered = count,
                "failed" => counts.failed = count,
                _ => {}
            }
        }
        Ok(counts)
    }
}

fn outbox_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<OutboxJob> {
    Ok(OutboxJob {
        id: row.get(0)?,
        kind: row.get(1)?,
        finding_id: row.get(2)?,
        scan_id: row.get(3)?,
        event_type: row.get(4)?,
        message_text: row.get(5)?,
        html_content: row.get(6)?,
        attachment_filename: row.get(7)?,
        status: row.get(8)?,
        attempts: row.get::<_, i64>(9)?.clamp(0, u32::MAX as i64) as u32,
        max_attempts: row.get::<_, i64>(10)?.clamp(0, u32::MAX as i64) as u32,
        next_attempt_at: parse_ts_sql(&row.get::<_, String>(11)?, 11)?,
        last_error: row.get(12)?,
        created_at: parse_ts_sql(&row.get::<_, String>(13)?, 13)?,
        delivered_at: row
            .get::<_, Option<String>>(14)?
            .as_deref()
            .map(|text| parse_ts_sql(text, 14))
            .transpose()?,
    })
}
