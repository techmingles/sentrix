//! Finding lifecycle, deduplication, atomic outbox enqueue, risk persistence,
//! reminders, and finding queries.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::baseline::SuppressionEntry;
use super::{FINDING_COLUMNS, Result, StorageError, Store, parse_ts_sql, row_to_finding, ts};
use crate::detectors::risk::assess_incident;
use crate::model::{
    Confidence, EvidenceItem, FindingDraft, FindingEventType, FindingRecord, FindingStatus,
    RiskFactor, Severity,
};

/// Callback event describing a finding lifecycle transition that may produce
/// an outbox item.
#[derive(Debug, Clone, Copy)]
pub struct LifecycleEvent<'a> {
    /// Event type.
    pub event_type: FindingEventType,
    /// Finding state after the transition.
    pub finding: &'a FindingRecord,
    /// Scan that caused the transition.
    pub scan_id: i64,
}

/// Outbox content built by the caller (report + alert text) and inserted in
/// the same transaction as the finding event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxContent {
    /// Outbox job kind (`incident`, `hourly_summary`, `reminder`, `manual`).
    pub kind: String,
    /// Telegram message text.
    pub message_text: String,
    /// HTML attachment content.
    pub html_content: String,
    /// Safe attachment filename.
    pub attachment_filename: String,
}

/// Parameters for applying one scan's detection outcomes.
pub struct ApplyRequest<'a> {
    /// Scan ID.
    pub scan_id: i64,
    /// Scan timestamp in UTC.
    pub now: DateTime<Utc>,
    /// Detection drafts produced by relevant detectors.
    pub drafts: &'a [FindingDraft],
    /// Rules whose relevant collector completed with full success, allowing
    /// absent conditions to resolve existing findings.
    pub resolvable_rules: &'a BTreeSet<String>,
    /// Minimum severity eligible for notifications.
    pub alert_min_severity: Severity,
    /// Whether Telegram delivery is enabled (outbox jobs are only queued then).
    pub notifications_enabled: bool,
    /// Whether unchanged findings are deduplicated.
    pub deduplicate: bool,
    /// Whether telemetry coverage was complete for risk confidence adjustment.
    pub coverage_complete: bool,
    /// Coverage warning used when incomplete.
    pub coverage_warning: &'a str,
}

/// Counts returned by [`Store::apply_detections`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplySummary {
    /// Newly created findings.
    pub new: u32,
    /// Existing findings whose evidence changed or severity decreased.
    pub changed: u32,
    /// Existing findings whose severity increased.
    pub severity_increased: u32,
    /// Resolved or expired-suppressed findings observed again.
    pub reopened: u32,
    /// Findings resolved because a successful observation no longer saw them.
    pub resolved: u32,
    /// Findings created/updated while suppressed.
    pub suppressed: u32,
    /// Observed, unchanged findings.
    pub unchanged: u32,
    /// Outbox jobs queued atomically with lifecycle events.
    pub alerts_queued: u32,
    /// Distinct observed finding fingerprints.
    pub observed: usize,
}

/// Default page size used when a caller does not specify a filter limit.
pub const DEFAULT_FINDING_LIMIT: u32 = 100;

/// Filter for finding queries (all fields are optional and parameterized).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingFilter {
    /// Severity filter.
    pub severity: Option<Severity>,
    /// Status filter.
    pub status: Option<FindingStatus>,
    /// Rule ID filter.
    pub rule_id: Option<String>,
    /// Inclusive lower bound on `last_seen`.
    pub from: Option<DateTime<Utc>>,
    /// Inclusive upper bound on `last_seen`.
    pub to: Option<DateTime<Utc>>,
    /// Maximum rows (clamped 1–500 by the store).
    pub limit: u32,
    /// Offset for pagination.
    pub offset: u32,
}

impl Default for FindingFilter {
    fn default() -> Self {
        Self {
            severity: None,
            status: None,
            rule_id: None,
            from: None,
            to: None,
            limit: DEFAULT_FINDING_LIMIT,
            offset: 0,
        }
    }
}

/// Severity histogram for active findings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityCounts {
    /// Info count.
    pub info: u64,
    /// Low count.
    pub low: u64,
    /// Medium count.
    pub medium: u64,
    /// High count.
    pub high: u64,
    /// Critical count.
    pub critical: u64,
    /// Total across severities.
    pub total: u64,
}

/// Finding lifecycle event counts since a point in time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeCounts {
    /// New findings.
    pub new: u64,
    /// Changed findings.
    pub changed: u64,
    /// Severity increases.
    pub severity_increased: u64,
    /// Resolved findings.
    pub resolved: u64,
    /// Reopened findings.
    pub reopened: u64,
    /// Suppressed findings.
    pub suppressed: u64,
}

impl ChangeCounts {
    /// Total lifecycle events across all types.
    pub fn total(&self) -> u64 {
        self.new
            + self.changed
            + self.severity_increased
            + self.resolved
            + self.reopened
            + self.suppressed
    }
}

/// Persisted finding lifecycle event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingEventRecord {
    /// Event row ID.
    pub id: i64,
    /// Finding ID.
    pub finding_id: i64,
    /// Scan ID when caused by a scan.
    pub scan_id: Option<i64>,
    /// Event type.
    pub event_type: FindingEventType,
    /// Previous severity when applicable.
    pub from_severity: Option<Severity>,
    /// New severity when applicable.
    pub to_severity: Option<Severity>,
    /// Human-readable summary.
    pub summary: String,
    /// Event timestamp in UTC.
    pub created_at: DateTime<Utc>,
}

fn parse_event_type(value: &str) -> FindingEventType {
    match value {
        "new" => FindingEventType::New,
        "changed" => FindingEventType::Changed,
        "severity_increased" => FindingEventType::SeverityIncreased,
        "resolved" => FindingEventType::Resolved,
        "reopened" => FindingEventType::Reopened,
        _ => FindingEventType::Suppressed,
    }
}

fn load_finding_by_fingerprint_tx(
    tx: &Transaction<'_>,
    fingerprint: &str,
) -> Result<Option<FindingRecord>> {
    let sql = format!("SELECT {FINDING_COLUMNS} FROM findings WHERE fingerprint = ?1");
    Ok(tx
        .query_row(&sql, params![fingerprint], row_to_finding)
        .optional()?)
}

fn load_finding_by_id_tx(tx: &Transaction<'_>, id: i64) -> Result<Option<FindingRecord>> {
    let sql = format!("SELECT {FINDING_COLUMNS} FROM findings WHERE id = ?1");
    Ok(tx.query_row(&sql, params![id], row_to_finding).optional()?)
}

fn active_suppression_tx(
    tx: &Transaction<'_>,
    rule_id: &str,
    entity_key: &str,
    now_text: &str,
) -> Result<Option<SuppressionEntry>> {
    let entry = tx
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

#[allow(clippy::too_many_arguments)]
fn insert_event_tx(
    tx: &Transaction<'_>,
    finding_id: i64,
    scan_id: i64,
    event_type: FindingEventType,
    from_severity: Option<Severity>,
    to_severity: Option<Severity>,
    summary: &str,
    detail: &Value,
    now_text: &str,
) -> Result<()> {
    tx.execute(
        "INSERT INTO finding_events
         (finding_id, scan_id, event_type, from_severity, to_severity, summary, detail_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            finding_id,
            scan_id,
            event_type.as_str(),
            from_severity.map(Severity::as_str),
            to_severity.map(Severity::as_str),
            summary,
            super::json_text(detail)?,
            now_text
        ],
    )?;
    Ok(())
}

fn event_alertable(event_type: FindingEventType) -> bool {
    matches!(
        event_type,
        FindingEventType::New
            | FindingEventType::Changed
            | FindingEventType::SeverityIncreased
            | FindingEventType::Reopened
    )
}

fn enqueue_for_event<F>(
    tx: &Transaction<'_>,
    req: &ApplyRequest<'_>,
    finding: &FindingRecord,
    event_type: FindingEventType,
    now_text: &str,
    build: &mut F,
) -> Result<bool>
where
    F: FnMut(&LifecycleEvent<'_>) -> Option<OutboxContent>,
{
    if !req.notifications_enabled
        || !event_alertable(event_type)
        || finding.severity < req.alert_min_severity
    {
        return Ok(false);
    }
    let Some(content) = build(&LifecycleEvent {
        event_type,
        finding,
        scan_id: req.scan_id,
    }) else {
        return Ok(false);
    };
    tx.execute(
        "INSERT INTO notification_outbox
         (kind, finding_id, scan_id, event_type, message_text, html_content, attachment_filename,
          status, attempts, max_attempts, next_attempt_at, last_error, created_at, delivered_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', 0, 5, ?8, NULL, ?8, NULL)",
        params![
            content.kind,
            finding.id,
            req.scan_id,
            event_type.as_str(),
            content.message_text,
            content.html_content,
            content.attachment_filename,
            now_text
        ],
    )?;
    tx.execute(
        "UPDATE findings SET last_notified_at = ?1 WHERE id = ?2",
        params![now_text, finding.id],
    )?;
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn update_content_tx(
    tx: &Transaction<'_>,
    id: i64,
    draft: &FindingDraft,
    now_text: &str,
    scan_id: i64,
) -> Result<()> {
    let evidence_json = super::json_text(&draft.evidence)?;
    let remediation_json = super::json_text(&draft.remediation)?;
    tx.execute(
        "UPDATE findings
         SET title = ?1, summary = ?2, severity = ?3, confidence = ?4, source = ?5,
             correlation_key = ?6, incident_id = ?7, evidence_json = ?8, remediation_json = ?9,
             last_seen = ?10, last_seen_scan_id = ?11, updated_at = ?10
         WHERE id = ?12",
        params![
            draft.title,
            draft.summary,
            draft.severity.as_str(),
            draft.confidence.as_str(),
            draft.source,
            draft.correlation_key,
            draft.incident_id(),
            evidence_json,
            remediation_json,
            now_text,
            scan_id,
            id
        ],
    )?;
    Ok(())
}

fn update_seen_tx(tx: &Transaction<'_>, id: i64, now_text: &str, scan_id: i64) -> Result<()> {
    tx.execute(
        "UPDATE findings SET last_seen = ?1, last_seen_scan_id = ?2, updated_at = ?1 WHERE id = ?3",
        params![now_text, scan_id, id],
    )?;
    Ok(())
}

fn reopen_tx(tx: &Transaction<'_>, id: i64, now_text: &str, scan_id: Option<i64>) -> Result<()> {
    tx.execute(
        "UPDATE findings
         SET status = 'open', resolved_at = NULL, suppression_reason = NULL,
             suppressed_until = NULL, updated_at = ?1,
             last_seen = COALESCE(?2, last_seen),
             last_seen_scan_id = COALESCE(?3, last_seen_scan_id)
         WHERE id = ?4",
        params![now_text, now_text, scan_id, id],
    )?;
    Ok(())
}

fn suppress_tx(
    tx: &Transaction<'_>,
    id: i64,
    reason: &str,
    until: Option<DateTime<Utc>>,
    now_text: &str,
) -> Result<()> {
    tx.execute(
        "UPDATE findings
         SET status = 'suppressed', suppression_reason = ?1, suppressed_until = ?2, updated_at = ?3
         WHERE id = ?4",
        params![reason, until.map(ts), now_text, id],
    )?;
    Ok(())
}

fn resolve_tx(tx: &Transaction<'_>, id: i64, now_text: &str) -> Result<()> {
    tx.execute(
        "UPDATE findings
         SET status = 'resolved', resolved_at = ?1, suppression_reason = NULL,
             suppressed_until = NULL, updated_at = ?1
         WHERE id = ?2",
        params![now_text, id],
    )?;
    Ok(())
}

fn load_findings_by_statuses_tx(
    tx: &Transaction<'_>,
    statuses: &[FindingStatus],
) -> Result<Vec<FindingRecord>> {
    let mut sql = format!("SELECT {FINDING_COLUMNS} FROM findings WHERE status IN (");
    for index in 0..statuses.len() {
        if index > 0 {
            sql.push(',');
        }
        sql.push('?');
        sql.push_str(&(index + 1).to_string());
    }
    sql.push_str(") ORDER BY id");
    let mut stmt = tx.prepare(&sql)?;
    let params: Vec<&str> = statuses.iter().map(|status| status.as_str()).collect();
    let rows = stmt.query_map(rusqlite::params_from_iter(params), row_to_finding)?;
    let mut findings = Vec::new();
    for row in rows {
        findings.push(row?);
    }
    Ok(findings)
}

fn recompute_risk_tx(
    tx: &Transaction<'_>,
    coverage_complete: bool,
    coverage_warning: &str,
    now_text: &str,
) -> Result<()> {
    let mut stmt = tx.prepare(&format!(
        "SELECT {FINDING_COLUMNS} FROM findings WHERE status != 'resolved' ORDER BY id"
    ))?;
    let rows = stmt.query_map([], row_to_finding)?;
    let mut findings = Vec::new();
    for row in rows {
        findings.push(row?);
    }
    let mut by_incident: BTreeMap<String, Vec<FindingRecord>> = BTreeMap::new();
    for finding in findings {
        by_incident
            .entry(finding.incident_id.clone())
            .or_default()
            .push(finding);
    }
    for group in by_incident.values() {
        let assessment = assess_incident(group, coverage_complete, coverage_warning);
        let factors_json = super::json_text(&assessment.factors)?;
        for finding in group {
            tx.execute(
                "UPDATE findings
                 SET risk_score = ?1, risk_factors_json = ?2, risk_confidence = ?3, updated_at = ?4
                 WHERE id = ?5",
                params![
                    i64::from(assessment.score),
                    factors_json,
                    assessment.confidence.as_str(),
                    now_text,
                    finding.id
                ],
            )?;
        }
    }
    Ok(())
}

impl Store {
    /// Apply one scan's detection outcomes, lifecycle transitions, outbox
    /// insertions, and risk recomputation in a single transaction.
    ///
    /// Guarantees:
    /// - A condition not observed in `drafts` is resolved only when its rule is
    ///   in `resolvable_rules` (successful relevant collection).
    /// - Suppressed findings remain visible and reopen when suppression ends,
    ///   unless a successful observation proves the condition is gone.
    /// - Finding event and outbox row are committed atomically.
    pub fn apply_detections<F>(
        &mut self,
        req: ApplyRequest<'_>,
        mut build: F,
    ) -> Result<ApplySummary>
    where
        F: FnMut(&LifecycleEvent<'_>) -> Option<OutboxContent>,
    {
        let now_text = ts(req.now);
        let tx = self.conn.transaction()?;
        let mut summary = ApplySummary::default();
        let mut observed: BTreeSet<String> = BTreeSet::new();

        // Deduplicate duplicate drafts for the same fingerprint, keeping the
        // highest severity variant.
        let mut unique: BTreeMap<String, &FindingDraft> = BTreeMap::new();
        for draft in req.drafts {
            let fingerprint = draft.fingerprint();
            let replace = unique
                .get(&fingerprint)
                .is_none_or(|existing| draft.severity > existing.severity);
            if replace {
                unique.insert(fingerprint, draft);
            }
        }
        summary.observed = unique.len();

        for (fingerprint, draft) in &unique {
            observed.insert(fingerprint.clone());
            let existing = load_finding_by_fingerprint_tx(&tx, fingerprint)?;
            let active_suppression =
                active_suppression_tx(&tx, &draft.rule_id, &draft.entity_key, &now_text)?;

            let Some(existing) = existing else {
                // New finding.
                let status = if active_suppression.is_some() {
                    FindingStatus::Suppressed
                } else {
                    FindingStatus::New
                };
                let suppression_reason = active_suppression.as_ref().map(|s| s.reason.clone());
                let suppressed_until = active_suppression.as_ref().and_then(|s| s.expires_at);
                let evidence_json = super::json_text(&draft.evidence)?;
                let remediation_json = super::json_text(&draft.remediation)?;
                tx.execute(
                    "INSERT INTO findings
                     (fingerprint, rule_id, title, summary, severity, confidence, source,
                      entity_key, correlation_key, status, first_seen, last_seen, resolved_at,
                      evidence_json, remediation_json, risk_score, risk_factors_json,
                      risk_confidence, incident_id, last_notified_at, suppression_reason,
                      suppressed_until, last_seen_scan_id, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11, NULL, ?12, ?13,
                             0, '[]', ?14, ?15, NULL, ?16, ?17, ?18, ?19, ?19)",
                    params![
                        fingerprint,
                        draft.rule_id,
                        draft.title,
                        draft.summary,
                        draft.severity.as_str(),
                        draft.confidence.as_str(),
                        draft.source,
                        draft.entity_key,
                        draft.correlation_key,
                        status.as_str(),
                        now_text,
                        evidence_json,
                        remediation_json,
                        draft.confidence.as_str(),
                        draft.incident_id(),
                        suppression_reason,
                        suppressed_until.map(ts),
                        req.scan_id,
                        now_text
                    ],
                )?;
                let id = tx.last_insert_rowid();
                let record = load_finding_by_id_tx(&tx, id)?
                    .ok_or_else(|| StorageError::NotFound(format!("finding {id}")))?;
                if active_suppression.is_some() {
                    insert_event_tx(
                        &tx,
                        id,
                        req.scan_id,
                        FindingEventType::Suppressed,
                        None,
                        Some(draft.severity),
                        &format!(
                            "Finding created suppressed by explicit user rule: {}",
                            active_suppression
                                .as_ref()
                                .map(|s| s.reason.as_str())
                                .unwrap_or("suppressed")
                        ),
                        &json!({ "fingerprint": fingerprint, "entity_key": draft.entity_key }),
                        &now_text,
                    )?;
                    summary.suppressed += 1;
                } else {
                    insert_event_tx(
                        &tx,
                        id,
                        req.scan_id,
                        FindingEventType::New,
                        None,
                        Some(draft.severity),
                        &draft.summary,
                        &json!({ "fingerprint": fingerprint, "entity_key": draft.entity_key }),
                        &now_text,
                    )?;
                    summary.new += 1;
                    if enqueue_for_event(
                        &tx,
                        &req,
                        &record,
                        FindingEventType::New,
                        &now_text,
                        &mut build,
                    )? {
                        summary.alerts_queued += 1;
                    }
                }
                continue;
            };

            let evidence_changed = existing.evidence != draft.evidence
                || existing.summary != draft.summary
                || existing.title != draft.title
                || existing.confidence != draft.confidence
                || existing.source != draft.source;
            let correlation_changed = existing.correlation_key != draft.correlation_key
                || existing.incident_id != draft.incident_id();
            let material_changed = evidence_changed || correlation_changed;
            let severity_increased = draft.severity > existing.severity;
            let severity_decreased = draft.severity < existing.severity;

            // Active suppression always wins while observed.
            if let Some(suppression) = &active_suppression {
                if existing.status != FindingStatus::Suppressed
                    || existing.suppression_reason.as_deref() != Some(suppression.reason.as_str())
                    || existing.suppressed_until != suppression.expires_at
                {
                    update_content_tx(&tx, existing.id, draft, &now_text, req.scan_id)?;
                    suppress_tx(
                        &tx,
                        existing.id,
                        &suppression.reason,
                        suppression.expires_at,
                        &now_text,
                    )?;
                    insert_event_tx(
                        &tx,
                        existing.id,
                        req.scan_id,
                        FindingEventType::Suppressed,
                        Some(existing.severity),
                        Some(draft.severity),
                        &format!(
                            "Finding is suppressed by explicit user rule: {}",
                            suppression.reason
                        ),
                        &json!({ "reason": suppression.reason, "expires_at": suppression.expires_at.map(ts) }),
                        &now_text,
                    )?;
                    summary.suppressed += 1;
                } else {
                    // Still suppressed and still present: keep content fresh without noise.
                    update_content_tx(&tx, existing.id, draft, &now_text, req.scan_id)?;
                }
                continue;
            }

            if existing.status == FindingStatus::Suppressed {
                // Suppression expired or was removed while the condition is observed.
                update_content_tx(&tx, existing.id, draft, &now_text, req.scan_id)?;
                reopen_tx(&tx, existing.id, &now_text, Some(req.scan_id))?;
                insert_event_tx(
                    &tx,
                    existing.id,
                    req.scan_id,
                    FindingEventType::Reopened,
                    Some(existing.severity),
                    Some(draft.severity),
                    "Finding observed again after suppression ended or expired",
                    &json!({ "fingerprint": fingerprint }),
                    &now_text,
                )?;
                summary.reopened += 1;
                let record = load_finding_by_id_tx(&tx, existing.id)?
                    .ok_or_else(|| StorageError::NotFound(format!("finding {}", existing.id)))?;
                if enqueue_for_event(
                    &tx,
                    &req,
                    &record,
                    FindingEventType::Reopened,
                    &now_text,
                    &mut build,
                )? {
                    summary.alerts_queued += 1;
                }
                continue;
            }

            if existing.status == FindingStatus::Resolved {
                // Condition observed again after resolution.
                update_content_tx(&tx, existing.id, draft, &now_text, req.scan_id)?;
                reopen_tx(&tx, existing.id, &now_text, Some(req.scan_id))?;
                insert_event_tx(
                    &tx,
                    existing.id,
                    req.scan_id,
                    FindingEventType::Reopened,
                    Some(existing.severity),
                    Some(draft.severity),
                    "Previously resolved finding was observed again",
                    &json!({ "fingerprint": fingerprint }),
                    &now_text,
                )?;
                summary.reopened += 1;
                let record = load_finding_by_id_tx(&tx, existing.id)?
                    .ok_or_else(|| StorageError::NotFound(format!("finding {}", existing.id)))?;
                if enqueue_for_event(
                    &tx,
                    &req,
                    &record,
                    FindingEventType::Reopened,
                    &now_text,
                    &mut build,
                )? {
                    summary.alerts_queued += 1;
                }
                continue;
            }

            // Existing New/Open finding.
            if severity_increased {
                update_content_tx(&tx, existing.id, draft, &now_text, req.scan_id)?;
                insert_event_tx(
                    &tx,
                    existing.id,
                    req.scan_id,
                    FindingEventType::SeverityIncreased,
                    Some(existing.severity),
                    Some(draft.severity),
                    &format!(
                        "Severity increased from {} to {}: {}",
                        existing.severity, draft.severity, draft.summary
                    ),
                    &json!({ "fingerprint": fingerprint }),
                    &now_text,
                )?;
                summary.severity_increased += 1;
                let record = load_finding_by_id_tx(&tx, existing.id)?
                    .ok_or_else(|| StorageError::NotFound(format!("finding {}", existing.id)))?;
                if enqueue_for_event(
                    &tx,
                    &req,
                    &record,
                    FindingEventType::SeverityIncreased,
                    &now_text,
                    &mut build,
                )? {
                    summary.alerts_queued += 1;
                }
            } else if material_changed || severity_decreased {
                update_content_tx(&tx, existing.id, draft, &now_text, req.scan_id)?;
                let event_summary = if severity_decreased {
                    format!(
                        "Severity decreased from {} to {}: {}",
                        existing.severity, draft.severity, draft.summary
                    )
                } else {
                    format!("Evidence changed: {}", draft.summary)
                };
                insert_event_tx(
                    &tx,
                    existing.id,
                    req.scan_id,
                    FindingEventType::Changed,
                    Some(existing.severity),
                    Some(draft.severity),
                    &event_summary,
                    &json!({ "fingerprint": fingerprint }),
                    &now_text,
                )?;
                summary.changed += 1;
                if material_changed {
                    let record = load_finding_by_id_tx(&tx, existing.id)?.ok_or_else(|| {
                        StorageError::NotFound(format!("finding {}", existing.id))
                    })?;
                    if enqueue_for_event(
                        &tx,
                        &req,
                        &record,
                        FindingEventType::Changed,
                        &now_text,
                        &mut build,
                    )? {
                        summary.alerts_queued += 1;
                    }
                }
            } else {
                // Unchanged and still present.
                update_seen_tx(&tx, existing.id, &now_text, req.scan_id)?;
                if !req.deduplicate && existing.severity.is_alertable() {
                    insert_event_tx(
                        &tx,
                        existing.id,
                        req.scan_id,
                        FindingEventType::Changed,
                        Some(existing.severity),
                        Some(existing.severity),
                        "Unchanged finding re-notified because deduplicate = false",
                        &json!({ "fingerprint": fingerprint, "deduplicate": false }),
                        &now_text,
                    )?;
                    summary.changed += 1;
                    let record = load_finding_by_id_tx(&tx, existing.id)?.ok_or_else(|| {
                        StorageError::NotFound(format!("finding {}", existing.id))
                    })?;
                    if enqueue_for_event(
                        &tx,
                        &req,
                        &record,
                        FindingEventType::Changed,
                        &now_text,
                        &mut build,
                    )? {
                        summary.alerts_queued += 1;
                    }
                } else {
                    summary.unchanged += 1;
                }
            }
        }

        // Resolve open/new findings whose rule had a successful relevant
        // observation and whose condition was not seen.
        for finding in
            load_findings_by_statuses_tx(&tx, &[FindingStatus::New, FindingStatus::Open])?
        {
            if observed.contains(&finding.fingerprint) {
                continue;
            }
            if req.resolvable_rules.contains(&finding.rule_id) {
                resolve_tx(&tx, finding.id, &now_text)?;
                insert_event_tx(
                    &tx,
                    finding.id,
                    req.scan_id,
                    FindingEventType::Resolved,
                    Some(finding.severity),
                    Some(finding.severity),
                    "Condition was not observed by a successful relevant collection",
                    &json!({ "fingerprint": finding.fingerprint }),
                    &now_text,
                )?;
                summary.resolved += 1;
            }
        }

        // Handle suppressed findings that were not observed in this scan: keep
        // them suppressed while the rule is active; resolve or reopen once the
        // suppression has expired or been removed.
        for finding in load_findings_by_statuses_tx(&tx, &[FindingStatus::Suppressed])? {
            if observed.contains(&finding.fingerprint) {
                continue;
            }
            if active_suppression_tx(&tx, &finding.rule_id, &finding.entity_key, &now_text)?
                .is_some()
            {
                continue;
            }
            if req.resolvable_rules.contains(&finding.rule_id) {
                resolve_tx(&tx, finding.id, &now_text)?;
                insert_event_tx(
                    &tx,
                    finding.id,
                    req.scan_id,
                    FindingEventType::Resolved,
                    Some(finding.severity),
                    Some(finding.severity),
                    "Suppression ended and the condition was not observed by a successful collection",
                    &json!({ "fingerprint": finding.fingerprint }),
                    &now_text,
                )?;
                summary.resolved += 1;
            } else {
                reopen_tx(&tx, finding.id, &now_text, None)?;
                insert_event_tx(
                    &tx,
                    finding.id,
                    req.scan_id,
                    FindingEventType::Reopened,
                    Some(finding.severity),
                    Some(finding.severity),
                    "Suppression ended; finding reopened pending fresh observation",
                    &json!({ "fingerprint": finding.fingerprint }),
                    &now_text,
                )?;
                summary.reopened += 1;
                let record = load_finding_by_id_tx(&tx, finding.id)?
                    .ok_or_else(|| StorageError::NotFound(format!("finding {}", finding.id)))?;
                if enqueue_for_event(
                    &tx,
                    &req,
                    &record,
                    FindingEventType::Reopened,
                    &now_text,
                    &mut build,
                )? {
                    summary.alerts_queued += 1;
                }
            }
        }

        recompute_risk_tx(&tx, req.coverage_complete, req.coverage_warning, &now_text)?;
        tx.commit()?;
        Ok(summary)
    }

    /// Queue reminders for unresolved High/Critical findings whose last
    /// notification is older than the configured interval (or never sent).
    pub fn enqueue_reminders<F>(
        &mut self,
        now: DateTime<Utc>,
        reminder_interval_hours: u32,
        alert_min_severity: Severity,
        mut build: F,
    ) -> Result<usize>
    where
        F: FnMut(&LifecycleEvent<'_>) -> Option<OutboxContent>,
    {
        let now_text = ts(now);
        let cutoff = ts(now - ChronoDuration::hours(i64::from(reminder_interval_hours.max(1))));
        let severity_clause = if alert_min_severity >= Severity::Critical {
            "severity = 'critical'"
        } else {
            "severity IN ('high', 'critical')"
        };
        let sql = format!(
            "SELECT {FINDING_COLUMNS} FROM findings
             WHERE status IN ('new', 'open')
               AND {severity_clause}
               AND (last_notified_at IS NULL OR last_notified_at <= ?1)
             ORDER BY id"
        );
        let tx = self.conn.transaction()?;
        let findings: Vec<FindingRecord> = {
            let mut stmt = tx.prepare(&sql)?;
            let rows = stmt.query_map(params![cutoff], row_to_finding)?;
            let mut list = Vec::new();
            for row in rows {
                list.push(row?);
            }
            list
        };
        let mut queued = 0usize;
        for finding in findings {
            if finding.severity < alert_min_severity {
                continue;
            }
            let Some(content) = build(&LifecycleEvent {
                event_type: FindingEventType::Changed,
                finding: &finding,
                scan_id: 0,
            }) else {
                continue;
            };
            tx.execute(
                "INSERT INTO notification_outbox
                 (kind, finding_id, scan_id, event_type, message_text, html_content,
                  attachment_filename, status, attempts, max_attempts, next_attempt_at,
                  last_error, created_at, delivered_at)
                 VALUES (?1, ?2, NULL, 'reminder', ?3, ?4, ?5, 'pending', 0, 5, ?6, NULL, ?6, NULL)",
                params![
                    content.kind,
                    finding.id,
                    content.message_text,
                    content.html_content,
                    content.attachment_filename,
                    now_text
                ],
            )?;
            tx.execute(
                "UPDATE findings SET last_notified_at = ?1 WHERE id = ?2",
                params![now_text, finding.id],
            )?;
            queued += 1;
        }
        tx.commit()?;
        Ok(queued)
    }

    /// Look up a finding by ID.
    pub fn finding_by_id(&self, id: i64) -> Result<Option<FindingRecord>> {
        let sql = format!("SELECT {FINDING_COLUMNS} FROM findings WHERE id = ?1");
        Ok(self
            .conn
            .query_row(&sql, params![id], row_to_finding)
            .optional()?)
    }

    /// Look up a finding by fingerprint.
    pub fn finding_by_fingerprint(&self, fingerprint: &str) -> Result<Option<FindingRecord>> {
        let sql = format!("SELECT {FINDING_COLUMNS} FROM findings WHERE fingerprint = ?1");
        Ok(self
            .conn
            .query_row(&sql, params![fingerprint], row_to_finding)
            .optional()?)
    }

    /// Parameterized, paginated finding search. Returns `(rows, total_matching)`.
    pub fn findings_filtered(&self, filter: &FindingFilter) -> Result<(Vec<FindingRecord>, u64)> {
        let limit = filter.limit.clamp(1, 500);
        let offset = filter.offset.min(1_000_000);
        let severity = filter.severity.map(Severity::as_str);
        let status = filter.status.map(FindingStatus::as_str);
        let rule_id = filter.rule_id.as_deref();
        let from = filter.from.map(ts);
        let to = filter.to.map(ts);

        let where_sql = "WHERE (?1 IS NULL OR severity = ?1)
                           AND (?2 IS NULL OR status = ?2)
                           AND (?3 IS NULL OR rule_id = ?3)
                           AND (?4 IS NULL OR last_seen >= ?4)
                           AND (?5 IS NULL OR last_seen <= ?5)";
        let total: i64 = self.conn.query_row(
            &format!("SELECT COUNT(*) FROM findings {where_sql}"),
            params![severity, status, rule_id, from, to],
            |row| row.get(0),
        )?;
        let sql = format!(
            "SELECT {FINDING_COLUMNS} FROM findings {where_sql}
             ORDER BY CASE severity
                 WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2
                 WHEN 'low' THEN 1 ELSE 0 END DESC,
                 last_seen DESC, id DESC
             LIMIT ?6 OFFSET ?7"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(
            params![severity, status, rule_id, from, to, limit, offset],
            row_to_finding,
        )?;
        let mut findings = Vec::new();
        for row in rows {
            findings.push(row?);
        }
        Ok((findings, total.max(0) as u64))
    }

    /// Active findings (`new` or `open`), highest severity first.
    pub fn active_findings(&self, limit: u32) -> Result<Vec<FindingRecord>> {
        let limit = limit.clamp(1, 500);
        let sql = format!(
            "SELECT {FINDING_COLUMNS} FROM findings
             WHERE status IN ('new', 'open')
             ORDER BY CASE severity
                 WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2
                 WHEN 'low' THEN 1 ELSE 0 END DESC,
                 last_seen DESC, id DESC
             LIMIT ?1"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![limit], row_to_finding)?;
        let mut findings = Vec::new();
        for row in rows {
            findings.push(row?);
        }
        Ok(findings)
    }

    /// All findings in an incident, newest first.
    pub fn findings_for_incident(&self, incident_id: &str) -> Result<Vec<FindingRecord>> {
        let sql = format!(
            "SELECT {FINDING_COLUMNS} FROM findings WHERE incident_id = ?1
             ORDER BY CASE severity
                 WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2
                 WHEN 'low' THEN 1 ELSE 0 END DESC, id DESC"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![incident_id], row_to_finding)?;
        let mut findings = Vec::new();
        for row in rows {
            findings.push(row?);
        }
        Ok(findings)
    }

    /// Severity histogram of active (`new`/`open`) findings.
    pub fn active_severity_counts(&self) -> Result<SeverityCounts> {
        self.severity_counts_where("status IN ('new', 'open')")
    }

    /// Severity histogram of all findings, optionally excluding resolved ones.
    pub fn severity_counts(&self, include_resolved: bool) -> Result<SeverityCounts> {
        if include_resolved {
            self.severity_counts_where("1 = 1")
        } else {
            self.severity_counts_where("status != 'resolved'")
        }
    }

    fn severity_counts_where(&self, clause: &str) -> Result<SeverityCounts> {
        let sql =
            format!("SELECT severity, COUNT(*) FROM findings WHERE {clause} GROUP BY severity");
        let mut counts = SeverityCounts::default();
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (severity, count) = row?;
            let count = count.max(0) as u64;
            match severity.as_str() {
                "info" => counts.info = count,
                "low" => counts.low = count,
                "medium" => counts.medium = count,
                "high" => counts.high = count,
                "critical" => counts.critical = count,
                _ => {}
            }
            counts.total += count;
        }
        Ok(counts)
    }

    /// Finding lifecycle event counts since `since`.
    pub fn change_counts(&self, since: DateTime<Utc>) -> Result<ChangeCounts> {
        let mut counts = ChangeCounts::default();
        let mut stmt = self.conn.prepare(
            "SELECT event_type, COUNT(*) FROM finding_events
             WHERE created_at >= ?1 GROUP BY event_type",
        )?;
        let rows = stmt.query_map(params![ts(since)], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (event_type, count) = row?;
            let count = count.max(0) as u64;
            match parse_event_type(&event_type) {
                FindingEventType::New => counts.new = count,
                FindingEventType::Changed => counts.changed = count,
                FindingEventType::SeverityIncreased => counts.severity_increased = count,
                FindingEventType::Resolved => counts.resolved = count,
                FindingEventType::Reopened => counts.reopened = count,
                FindingEventType::Suppressed => counts.suppressed = count,
            }
        }
        Ok(counts)
    }

    /// Lifecycle events for one finding, newest first.
    pub fn finding_events(&self, finding_id: i64, limit: u32) -> Result<Vec<FindingEventRecord>> {
        let limit = limit.clamp(1, 500);
        let mut stmt = self.conn.prepare(
            "SELECT id, finding_id, scan_id, event_type, from_severity, to_severity, summary, created_at
             FROM finding_events WHERE finding_id = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![finding_id, limit], event_from_row)?;
        let mut events = Vec::new();
        for row in rows {
            events.push(row?);
        }
        Ok(events)
    }

    /// Recent lifecycle events across all findings, newest first.
    pub fn recent_finding_events(
        &self,
        since: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<FindingEventRecord>> {
        let limit = limit.clamp(1, 500);
        let mut stmt = self.conn.prepare(
            "SELECT id, finding_id, scan_id, event_type, from_severity, to_severity, summary, created_at
             FROM finding_events WHERE created_at >= ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![ts(since), limit], event_from_row)?;
        let mut events = Vec::new();
        for row in rows {
            events.push(row?);
        }
        Ok(events)
    }
}

fn event_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FindingEventRecord> {
    let event_type: String = row.get(3)?;
    let parse_severity =
        |value: Option<String>, column: usize| -> rusqlite::Result<Option<Severity>> {
            value
                .map(|text| {
                    text.parse::<Severity>().map_err(|err| {
                        rusqlite::Error::FromSqlConversionFailure(
                            column,
                            rusqlite::types::Type::Text,
                            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, err)),
                        )
                    })
                })
                .transpose()
        };
    Ok(FindingEventRecord {
        id: row.get(0)?,
        finding_id: row.get(1)?,
        scan_id: row.get(2)?,
        event_type: parse_event_type(&event_type),
        from_severity: parse_severity(row.get(4)?, 4)?,
        to_severity: parse_severity(row.get(5)?, 5)?,
        summary: row.get(6)?,
        created_at: parse_ts_sql(&row.get::<_, String>(7)?, 7)?,
    })
}

// Keep helper types referenced for callers constructing filters.
#[allow(dead_code)]
fn _type_anchors(_a: EvidenceItem, _b: RiskFactor, _c: Confidence) {}
