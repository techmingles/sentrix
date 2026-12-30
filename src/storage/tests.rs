//! Storage lifecycle, migration, baseline, outbox, cleanup, parameterized
//! query, and concurrency tests.

use std::collections::BTreeSet;
use std::sync::{Arc, Barrier};
use std::thread;

use chrono::{Duration as ChronoDuration, TimeZone};
use serde_json::json;

use super::outbox::MAX_OUTBOX_ERROR_CHARS;
use super::*;
use crate::model::{
    CollectorError, CollectorStatus, Confidence, EvidenceItem, FindingDraft, FindingEventType,
    FindingStatus, Platform, ScanKind, ScanRunStatus, Severity,
};

fn fixed_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5)
        .single()
        .expect("valid fixed time")
}

fn seed_scan(store: &mut Store, at: DateTime<Utc>) -> i64 {
    let id = store
        .start_scan(
            ScanKind::Manual,
            at,
            "full",
            "test-device",
            Platform::Windows,
        )
        .expect("start scan");
    store
        .finish_scan(
            id,
            at + ChronoDuration::seconds(1),
            ScanRunStatus::Success,
            1,
            1,
            Some("Windows 11 Pro"),
            Some("24H2"),
            "all collectors succeeded",
        )
        .expect("finish scan");
    id
}

fn draft(rule: &str, severity: Severity, entity: &str, summary: &str) -> FindingDraft {
    FindingDraft {
        rule_id: rule.to_owned(),
        title: "Test finding".to_owned(),
        summary: summary.to_owned(),
        severity,
        confidence: Confidence::High,
        source: "test".to_owned(),
        entity_key: entity.to_owned(),
        correlation_key: format!("socket:{entity}"),
        evidence: vec![EvidenceItem::new("entity", entity)],
        remediation: vec!["Review manually".to_owned()],
    }
}

fn alert_content(_event: &LifecycleEvent<'_>) -> Option<OutboxContent> {
    Some(OutboxContent {
        kind: "incident".to_owned(),
        message_text: "alert message".to_owned(),
        html_content: "<html><body>report</body></html>".to_owned(),
        attachment_filename: "incident.html".to_owned(),
    })
}

#[allow(clippy::too_many_arguments)]
fn apply(
    store: &mut Store,
    scan_id: i64,
    now: DateTime<Utc>,
    drafts: &[FindingDraft],
    resolvable: &[&str],
    notifications_enabled: bool,
) -> ApplySummary {
    let rules: BTreeSet<String> = resolvable.iter().map(|rule| (*rule).to_owned()).collect();
    store
        .apply_detections(
            ApplyRequest {
                scan_id,
                now,
                drafts,
                resolvable_rules: &rules,
                alert_min_severity: Severity::Medium,
                notifications_enabled,
                deduplicate: true,
                coverage_complete: true,
                coverage_warning: "",
            },
            alert_content,
        )
        .expect("apply detections")
}

#[test]
fn migration_is_idempotent_and_persists_across_reopen() {
    let memory = Store::open_in_memory().expect("memory store");
    assert_eq!(
        memory.applied_migrations().expect("migrations"),
        vec![SCHEMA_VERSION]
    );
    assert_eq!(
        memory.schema_version().expect("schema version"),
        SCHEMA_VERSION
    );
    assert!(memory.path().is_none());

    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("nested").join("sentinel.sqlite3");
    {
        let mut store = Store::open(&path).expect("open file store");
        assert_eq!(
            store.applied_migrations().expect("migrations"),
            vec![SCHEMA_VERSION]
        );
        assert_eq!(
            store.schema_version().expect("schema version"),
            SCHEMA_VERSION
        );
        assert_eq!(store.path(), Some(path.as_path()));
        assert_eq!(store.data_dir(), path.parent().expect("parent"));
        seed_scan(&mut store, fixed_time());
    }
    let reopened = Store::open(&path).expect("reopen file store");
    assert_eq!(
        reopened.applied_migrations().expect("migrations"),
        vec![SCHEMA_VERSION]
    );
    assert_eq!(reopened.scans(10).expect("scans").len(), 1);
}

#[test]
fn timestamps_are_stored_as_utc_rfc3339_and_roundtrip() {
    let now = fixed_time();
    let text = ts(now);
    assert_eq!(text, "2026-01-02T03:04:05.000Z");
    assert!(text.ends_with('Z'));
    assert_eq!(parse_ts(&text).expect("parse"), now);
    assert_eq!(
        parse_ts("2026-01-02T03:04:05+02:00").expect("offset parse"),
        now - ChronoDuration::hours(2)
    );
    assert!(parse_ts("not-a-timestamp").is_err());
    assert_eq!(
        ts(now + ChronoDuration::milliseconds(250)),
        "2026-01-02T03:04:05.250Z"
    );
}

#[test]
fn initial_baseline_is_idempotent_and_explicit_approval_upgrades_entries() {
    let now = fixed_time();
    let mut store = Store::open_in_memory().expect("store");
    assert!(!store.baseline_exists("socket").expect("exists"));

    let first = vec![
        (
            "tcp|127.0.0.1:445".to_owned(),
            json!({"process_name": "lsass", "pid": 4}),
        ),
        (
            "tcp|0.0.0.0:8080".to_owned(),
            json!({"process_name": "app", "pid": 42}),
        ),
    ];
    assert_eq!(
        store
            .create_initial_baseline("socket", &first, "initial_baseline", now)
            .expect("first baseline"),
        2
    );
    assert!(store.baseline_exists("socket").expect("exists"));

    let second = vec![
        (
            "tcp|0.0.0.0:8080".to_owned(),
            json!({"process_name": "changed", "pid": 99}),
        ),
        (
            "tcp|0.0.0.0:8443".to_owned(),
            json!({"process_name": "new", "pid": 50}),
        ),
    ];
    assert_eq!(
        store
            .create_initial_baseline(
                "socket",
                &second,
                "initial_baseline",
                now + ChronoDuration::seconds(10),
            )
            .expect("second baseline"),
        1,
        "existing entries must never be overwritten"
    );
    let entries = store.baseline_entries("socket").expect("entries");
    assert_eq!(entries.len(), 3);
    let existing = entries
        .iter()
        .find(|entry| entry.entity_key == "tcp|0.0.0.0:8080")
        .expect("existing entry");
    assert_eq!(existing.value["process_name"], "app");
    assert_eq!(existing.source, "initial_baseline");
    assert!(
        existing
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("trusted initial baseline")
    );

    let approved_at = now + ChronoDuration::seconds(20);
    store
        .approve_baseline(
            "socket",
            "tcp|0.0.0.0:8080",
            &json!({"process_name": "app", "approved": true}),
            "expected local service",
            approved_at,
        )
        .expect("approve");
    let entries = store.baseline_entries("socket").expect("entries");
    let approved = entries
        .iter()
        .find(|entry| entry.entity_key == "tcp|0.0.0.0:8080")
        .expect("approved entry");
    assert_eq!(approved.source, "user_approval");
    assert_eq!(approved.reason.as_deref(), Some("expected local service"));
    assert_eq!(approved.value["approved"], true);
    assert_eq!(approved.approved_at, Some(approved_at));

    let summary = store.baseline_summary("socket").expect("summary");
    assert_eq!(summary.entries, 3);
    assert_eq!(summary.initial_entries, 2);
    assert_eq!(summary.user_approved_entries, 1);
    let value_map = store.baseline_value_map("socket").expect("map");
    assert_eq!(value_map.len(), 3);

    assert!(store.create_initial_baseline("  ", &[], "x", now).is_err());
    assert!(
        store
            .approve_baseline("socket", "tcp|1.2.3.4:1", &json!({}), "   ", now)
            .is_err()
    );
    assert!(
        store
            .approve_baseline("", "key", &json!({}), "reason", now)
            .is_err()
    );

    let audit = store.audit_entries(20).expect("audit");
    assert_eq!(
        audit
            .iter()
            .filter(|entry| entry.event_type == "baseline_created")
            .count(),
        2
    );
    assert_eq!(
        audit
            .iter()
            .filter(|entry| entry.event_type == "baseline_approved")
            .count(),
        1
    );
}

#[test]
fn unchanged_findings_are_deduplicated_and_severity_increase_emits_one_event_and_alert() {
    let mut store = Store::open_in_memory().expect("store");
    let t0 = fixed_time();
    let scan = seed_scan(&mut store, t0);
    let mut high = draft(
        "NET-002",
        Severity::High,
        "tcp|0.0.0.0:8080",
        "Listener on 0.0.0.0:8080",
    );

    let first = apply(&mut store, scan, t0, &[high.clone()], &["NET-002"], true);
    assert_eq!(first.new, 1);
    assert_eq!(first.alerts_queued, 1);
    let finding_id = store
        .findings_filtered(&FindingFilter::default())
        .expect("findings")
        .0[0]
        .id;
    assert_eq!(
        store.finding_events(finding_id, 10).expect("events").len(),
        1
    );
    assert_eq!(store.outbox_jobs(10).expect("outbox").len(), 1);

    let t1 = t0 + ChronoDuration::minutes(5);
    let second = apply(&mut store, scan, t1, &[high.clone()], &["NET-002"], true);
    assert_eq!(second.unchanged, 1);
    assert_eq!(second.new, 0);
    assert_eq!(second.alerts_queued, 0);
    let finding = store
        .finding_by_id(finding_id)
        .expect("find")
        .expect("finding");
    assert_eq!(finding.last_seen, t1);
    assert_eq!(
        store.finding_events(finding_id, 10).expect("events").len(),
        1,
        "unchanged observation must not add lifecycle events"
    );
    assert_eq!(store.outbox_jobs(10).expect("outbox").len(), 1);

    high.severity = Severity::Critical;
    high.summary = "Listener on 0.0.0.0:8080 exposed".to_owned();
    let t2 = t0 + ChronoDuration::minutes(10);
    let third = apply(&mut store, scan, t2, &[high.clone()], &["NET-002"], true);
    assert_eq!(third.severity_increased, 1);
    assert_eq!(third.alerts_queued, 1);
    let events = store.finding_events(finding_id, 10).expect("events");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type, FindingEventType::SeverityIncreased);
    assert_eq!(events[0].from_severity, Some(Severity::High));
    assert_eq!(events[0].to_severity, Some(Severity::Critical));
    assert_eq!(store.outbox_jobs(10).expect("outbox").len(), 2);
    let finding = store
        .finding_by_id(finding_id)
        .expect("find")
        .expect("finding");
    assert_eq!(finding.severity, Severity::Critical);
    assert!(finding.risk_score >= 85);

    high.severity = Severity::Low;
    let t3 = t0 + ChronoDuration::minutes(15);
    let fourth = apply(&mut store, scan, t3, &[high], &["NET-002"], true);
    assert_eq!(fourth.changed, 1);
    assert_eq!(fourth.alerts_queued, 0);
    let events = store.finding_events(finding_id, 10).expect("events");
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].event_type, FindingEventType::Changed);
    assert_eq!(store.outbox_jobs(10).expect("outbox").len(), 2);
}

#[test]
fn duplicate_drafts_for_same_fingerprint_keep_highest_severity() {
    let mut store = Store::open_in_memory().expect("store");
    let t0 = fixed_time();
    let scan = seed_scan(&mut store, t0);
    let low = draft("NET-002", Severity::Low, "tcp|0.0.0.0:8080", "Listener low");
    let critical = draft(
        "NET-002",
        Severity::Critical,
        "tcp|0.0.0.0:8080",
        "Listener critical",
    );
    let summary = apply(&mut store, scan, t0, &[low, critical], &["NET-002"], false);
    assert_eq!(summary.observed, 1);
    assert_eq!(summary.new, 1);
    let finding = store
        .findings_filtered(&FindingFilter::default())
        .expect("findings")
        .0
        .remove(0);
    assert_eq!(finding.severity, Severity::Critical);
    assert_eq!(finding.summary, "Listener critical");
    assert_eq!(
        store.finding_events(finding.id, 10).expect("events").len(),
        1
    );
}

#[test]
fn alerts_obey_minimum_severity_notifications_flag_and_content_builder() {
    let mut store = Store::open_in_memory().expect("store");
    let t0 = fixed_time();
    let scan = seed_scan(&mut store, t0);

    let high = draft("NET-002", Severity::High, "tcp|0.0.0.0:9090", "Listener");
    let rules: BTreeSet<String> = ["NET-002".to_owned()].into_iter().collect();
    let summary = store
        .apply_detections(
            ApplyRequest {
                scan_id: scan,
                now: t0,
                drafts: &[high],
                resolvable_rules: &rules,
                alert_min_severity: Severity::High,
                notifications_enabled: false,
                deduplicate: true,
                coverage_complete: true,
                coverage_warning: "",
            },
            alert_content,
        )
        .expect("disabled notifications");
    assert_eq!(summary.new, 1);
    assert_eq!(summary.alerts_queued, 0);

    let medium = draft(
        "AUTH-001",
        Severity::Medium,
        "auth|4625",
        "Repeated logon failures",
    );
    let rules: BTreeSet<String> = ["AUTH-001".to_owned()].into_iter().collect();
    let summary = store
        .apply_detections(
            ApplyRequest {
                scan_id: scan,
                now: t0,
                drafts: &[medium],
                resolvable_rules: &rules,
                alert_min_severity: Severity::High,
                notifications_enabled: true,
                deduplicate: true,
                coverage_complete: true,
                coverage_warning: "",
            },
            alert_content,
        )
        .expect("below threshold");
    assert_eq!(summary.new, 1);
    assert_eq!(summary.alerts_queued, 0);

    let critical = draft(
        "SYS-001",
        Severity::Critical,
        "service|TermService",
        "Critical service stopped",
    );
    let rules: BTreeSet<String> = ["SYS-001".to_owned()].into_iter().collect();
    let summary = store
        .apply_detections(
            ApplyRequest {
                scan_id: scan,
                now: t0,
                drafts: &[critical],
                resolvable_rules: &rules,
                alert_min_severity: Severity::Medium,
                notifications_enabled: true,
                deduplicate: true,
                coverage_complete: true,
                coverage_warning: "",
            },
            |_| None,
        )
        .expect("builder declined");
    assert_eq!(summary.new, 1);
    assert_eq!(summary.alerts_queued, 0);
    assert!(store.outbox_jobs(10).expect("outbox").is_empty());
}

#[test]
fn only_successful_relevant_rules_resolve_findings() {
    let mut store = Store::open_in_memory().expect("store");
    let t0 = fixed_time();
    let scan = seed_scan(&mut store, t0);
    let drafts = vec![
        draft("NET-002", Severity::High, "tcp|0.0.0.0:8080", "Listener"),
        draft(
            "FW-002",
            Severity::High,
            "firewall_rule|Allow-Any",
            "Permissive inbound rule",
        ),
    ];
    let created = apply(&mut store, scan, t0, &drafts, &["NET-002", "FW-002"], false);
    assert_eq!(created.new, 2);

    // Both conditions disappear, but firewall rule enumeration was incomplete,
    // so only the successfully covered rule may resolve its finding.
    let t1 = t0 + ChronoDuration::minutes(1);
    let scan2 = seed_scan(&mut store, t1);
    let partial = apply(&mut store, scan2, t1, &[], &["NET-002"], false);
    assert_eq!(partial.resolved, 1);
    let findings = store
        .findings_filtered(&FindingFilter::default())
        .expect("findings")
        .0;
    let net = findings
        .iter()
        .find(|finding| finding.rule_id == "NET-002")
        .expect("NET-002");
    let fw = findings
        .iter()
        .find(|finding| finding.rule_id == "FW-002")
        .expect("FW-002");
    assert_eq!(net.status, FindingStatus::Resolved);
    assert_eq!(net.resolved_at, Some(t1));
    assert_eq!(fw.status, FindingStatus::New);
    assert_eq!(fw.resolved_at, None);
    let fw_id = fw.id;

    // A failed collector scan with no successfully covered rules resolves nothing.
    let t2 = t0 + ChronoDuration::minutes(2);
    let scan3 = seed_scan(&mut store, t2);
    let failed = apply(&mut store, scan3, t2, &[], &[], false);
    assert_eq!(failed.resolved, 0);
    let fw = store.finding_by_id(fw_id).expect("find").expect("finding");
    assert_eq!(fw.status, FindingStatus::New);

    // A later successful scan resolves FW-002 and observing NET-002 reopens it.
    let t3 = t0 + ChronoDuration::minutes(3);
    let scan4 = seed_scan(&mut store, t3);
    let observed_again = apply(
        &mut store,
        scan4,
        t3,
        &[draft(
            "NET-002",
            Severity::High,
            "tcp|0.0.0.0:8080",
            "Listener",
        )],
        &["NET-002", "FW-002"],
        false,
    );
    assert_eq!(observed_again.reopened, 1);
    assert_eq!(observed_again.resolved, 1);
    let net = store.finding_by_id(net.id).expect("find").expect("finding");
    assert_eq!(net.status, FindingStatus::Open);
    assert_eq!(net.resolved_at, None);
    let fw = store.finding_by_id(fw_id).expect("find").expect("finding");
    assert_eq!(fw.status, FindingStatus::Resolved);
}

#[test]
fn suppression_marks_existing_findings_and_reopens_when_it_expires_or_is_removed() {
    let mut store = Store::open_in_memory().expect("store");
    let t0 = fixed_time();
    let scan = seed_scan(&mut store, t0);
    let finding_draft = draft("NET-002", Severity::High, "tcp|0.0.0.0:8080", "Listener");
    apply(
        &mut store,
        scan,
        t0,
        std::slice::from_ref(&finding_draft),
        &["NET-002"],
        true,
    );
    let finding = store
        .findings_filtered(&FindingFilter::default())
        .expect("findings")
        .0
        .remove(0);
    assert_eq!(finding.status, FindingStatus::New);

    let expiry = t0 + ChronoDuration::hours(24);
    let affected = store
        .add_suppression(
            "NET-002",
            "tcp|0.0.0.0:8080",
            "accepted risk window",
            Some(expiry),
            t0 + ChronoDuration::minutes(1),
        )
        .expect("suppress");
    assert_eq!(affected, 1);
    let finding = store
        .finding_by_id(finding.id)
        .expect("find")
        .expect("finding");
    assert_eq!(finding.status, FindingStatus::Suppressed);
    assert_eq!(
        finding.suppression_reason.as_deref(),
        Some("accepted risk window")
    );
    assert_eq!(finding.suppressed_until, Some(expiry));
    assert_eq!(
        store
            .active_suppression(
                "NET-002",
                "tcp|0.0.0.0:8080",
                t0 + ChronoDuration::minutes(2)
            )
            .expect("active")
            .expect("suppression")
            .reason,
        "accepted risk window"
    );
    assert!(
        store
            .active_suppression("NET-002", "tcp|0.0.0.0:8080", expiry)
            .expect("expired lookup")
            .is_none()
    );
    assert!(
        store
            .suppressions(false, expiry)
            .expect("active")
            .is_empty()
    );
    let all = store.suppressions(true, expiry).expect("all");
    assert_eq!(all.len(), 1);
    assert!(!suppression_is_active(&all[0], expiry));
    assert!(suppression_is_active(
        &all[0],
        expiry - ChronoDuration::seconds(1)
    ));

    // While active, observing the finding keeps it suppressed without alerts.
    let still = apply(
        &mut store,
        scan,
        t0 + ChronoDuration::hours(2),
        std::slice::from_ref(&finding_draft),
        &["NET-002"],
        true,
    );
    assert_eq!(still.suppressed, 0);
    assert_eq!(still.reopened, 0);
    assert_eq!(still.alerts_queued, 0);
    let finding = store
        .finding_by_id(finding.id)
        .expect("find")
        .expect("finding");
    assert_eq!(finding.status, FindingStatus::Suppressed);

    // After expiry, observing the condition reopens the finding with an alert.
    let reopened = apply(
        &mut store,
        scan,
        expiry + ChronoDuration::seconds(1),
        &[finding_draft],
        &["NET-002"],
        true,
    );
    assert_eq!(reopened.reopened, 1);
    assert_eq!(reopened.alerts_queued, 1);
    let finding = store
        .finding_by_id(finding.id)
        .expect("find")
        .expect("finding");
    assert_eq!(finding.status, FindingStatus::Open);
    assert_eq!(finding.resolved_at, None);
    assert_eq!(finding.suppression_reason, None);
    assert_eq!(finding.suppressed_until, None);

    // Removing a wildcard suppression reopens an unobserved suppressed finding
    // pending fresh observation.
    let t2 = expiry + ChronoDuration::minutes(10);
    assert_eq!(
        store
            .add_suppression("*", "*", "maintenance window", None, t2)
            .expect("wildcard"),
        1
    );
    let finding = store
        .finding_by_id(finding.id)
        .expect("find")
        .expect("finding");
    assert_eq!(finding.status, FindingStatus::Suppressed);
    assert!(store.remove_suppression("*", "*", t2).expect("remove"));
    assert!(
        !store
            .remove_suppression("*", "*", t2)
            .expect("remove again")
    );
    let pending = apply(
        &mut store,
        scan,
        t2 + ChronoDuration::minutes(1),
        &[],
        &[],
        false,
    );
    assert_eq!(pending.reopened, 1);
    let finding = store
        .finding_by_id(finding.id)
        .expect("find")
        .expect("finding");
    assert_eq!(finding.status, FindingStatus::Open);

    assert!(
        store
            .add_suppression("", "key", "reason", None, t2)
            .is_err()
    );
    assert!(
        store
            .add_suppression("NET-002", "", "reason", None, t2)
            .is_err()
    );
    assert!(
        store
            .add_suppression("NET-002", "key", "   ", None, t2)
            .is_err()
    );
    assert!(
        store
            .add_suppression("NET-002", "key", "reason", Some(t2), t2)
            .is_err()
    );
}

#[test]
fn finding_event_and_outbox_commit_or_roll_back_atomically() {
    let mut store = Store::open_in_memory().expect("store");
    let t0 = fixed_time();
    let scan = seed_scan(&mut store, t0);
    store
        .conn
        .execute_batch(
            "CREATE TRIGGER fail_outbox_insert BEFORE INSERT ON notification_outbox
             BEGIN SELECT RAISE(ABORT, 'simulated outbox failure'); END;",
        )
        .expect("install trigger");

    let drafts = vec![draft(
        "NET-002",
        Severity::High,
        "tcp|0.0.0.0:8080",
        "Listener",
    )];
    let rules: BTreeSet<String> = ["NET-002".to_owned()].into_iter().collect();
    let result = store.apply_detections(
        ApplyRequest {
            scan_id: scan,
            now: t0,
            drafts: &drafts,
            resolvable_rules: &rules,
            alert_min_severity: Severity::Medium,
            notifications_enabled: true,
            deduplicate: true,
            coverage_complete: true,
            coverage_warning: "",
        },
        alert_content,
    );
    assert!(result.is_err(), "outbox failure must fail the transaction");
    assert_eq!(
        store
            .findings_filtered(&FindingFilter::default())
            .expect("findings")
            .1,
        0,
        "finding insert must roll back with the failed outbox insert"
    );
    assert!(
        store
            .recent_finding_events(t0 - ChronoDuration::days(1), 10)
            .expect("events")
            .is_empty()
    );
    assert!(store.outbox_jobs(10).expect("outbox").is_empty());
    let count: i64 = store
        .conn
        .query_row("SELECT COUNT(*) FROM findings", [], |row| row.get(0))
        .expect("count");
    assert_eq!(count, 0);

    store
        .conn
        .execute_batch("DROP TRIGGER fail_outbox_insert;")
        .expect("drop trigger");
    let retried = apply(&mut store, scan, t0, &drafts, &["NET-002"], true);
    assert_eq!(retried.new, 1);
    assert_eq!(retried.alerts_queued, 1);
    let findings = store
        .findings_filtered(&FindingFilter::default())
        .expect("findings")
        .0;
    assert_eq!(findings.len(), 1);
    let events = store
        .recent_finding_events(t0 - ChronoDuration::days(1), 10)
        .expect("events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].finding_id, findings[0].id);
    assert_eq!(store.outbox_jobs(10).expect("outbox").len(), 1);
}

#[test]
fn outbox_retry_schedule_respects_attempts_next_time_and_failure_limit() {
    let mut store = Store::open_in_memory().expect("store");
    let t0 = fixed_time();
    let job = store
        .enqueue_summary_outbox(
            "manual",
            None,
            "message",
            "<html>report</html>",
            "manual.html",
            t0,
        )
        .expect("enqueue");
    assert_eq!(store.pending_outbox(t0, 10).expect("pending").len(), 1);
    assert_eq!(store.outbox_counts().expect("counts").pending, 1);
    assert_eq!(
        store.outbox_job(job).expect("job").expect("row").status,
        "pending"
    );

    let long_error = "e".repeat(MAX_OUTBOX_ERROR_CHARS + 50);
    let next = t0 + ChronoDuration::seconds(30);
    let status = store
        .record_outbox_failure(job, next, &long_error, false)
        .expect("record failure");
    assert_eq!(status, "pending");
    let record = store.outbox_job(job).expect("job").expect("row");
    assert_eq!(record.attempts, 1);
    assert_eq!(record.next_attempt_at, next);
    assert_eq!(
        record.last_error.as_deref().map(str::len),
        Some(MAX_OUTBOX_ERROR_CHARS)
    );
    assert!(record.is_retryable());
    assert!(store.pending_outbox(t0, 10).expect("pending").is_empty());
    assert_eq!(store.pending_outbox(next, 10).expect("pending").len(), 1);

    for attempt in 2..=5 {
        let status = store
            .record_outbox_failure(
                job,
                next + ChronoDuration::seconds(attempt),
                "temporary",
                false,
            )
            .expect("failure");
        if attempt == 5 {
            assert_eq!(status, "failed");
        } else {
            assert_eq!(status, "pending");
        }
    }
    let failed = store.outbox_job(job).expect("job").expect("row");
    assert_eq!(failed.attempts, 5);
    assert_eq!(failed.status, "failed");
    assert!(!failed.is_retryable());
    assert!(
        store
            .pending_outbox(next + ChronoDuration::hours(1), 10)
            .expect("pending")
            .is_empty()
    );
    let counts = store.outbox_counts().expect("counts");
    assert_eq!(counts.pending, 0);
    assert_eq!(counts.failed, 1);

    let permanent = store
        .enqueue_summary_outbox("manual", None, "message2", "<html>2</html>", "m2.html", t0)
        .expect("enqueue");
    assert_eq!(
        store
            .record_outbox_failure(permanent, t0, "permanent", true)
            .expect("permanent"),
        "failed"
    );

    let delivered_job = store
        .enqueue_summary_outbox("manual", None, "message3", "<html>3</html>", "m3.html", t0)
        .expect("enqueue");
    store
        .record_outbox_failure(
            delivered_job,
            t0 + ChronoDuration::seconds(30),
            "transient",
            false,
        )
        .expect("failure");
    let delivered_at = t0 + ChronoDuration::seconds(40);
    store
        .mark_outbox_delivered(delivered_job, delivered_at)
        .expect("deliver");
    let delivered = store.outbox_job(delivered_job).expect("job").expect("row");
    assert_eq!(delivered.status, "delivered");
    assert_eq!(delivered.delivered_at, Some(delivered_at));
    assert_eq!(delivered.last_error, None);
    let counts = store.outbox_counts().expect("counts");
    assert_eq!(counts.delivered, 1);
    assert_eq!(counts.failed, 2);
    assert_eq!(counts.pending, 0);
}

#[test]
fn reminders_queue_high_and_critical_findings_with_interval_dedup() {
    let mut store = Store::open_in_memory().expect("store");
    let t0 = fixed_time();
    let scan = seed_scan(&mut store, t0);
    let drafts = vec![
        draft("NET-002", Severity::High, "tcp|0.0.0.0:8080", "Listener"),
        draft(
            "SYS-001",
            Severity::Critical,
            "service|TermService",
            "Critical service stopped",
        ),
        draft(
            "FW-001",
            Severity::Low,
            "firewall_profile|domain",
            "Firewall disabled",
        ),
    ];
    apply(
        &mut store,
        scan,
        t0,
        &drafts,
        &["NET-002", "SYS-001", "FW-001"],
        false,
    );
    let mut build = |event: &LifecycleEvent<'_>| {
        Some(OutboxContent {
            kind: "reminder".to_owned(),
            message_text: format!("reminder {}", event.finding.rule_id),
            html_content: "<html>reminder</html>".to_owned(),
            attachment_filename: "reminder.html".to_owned(),
        })
    };

    let first = t0 + ChronoDuration::hours(1);
    assert_eq!(
        store
            .enqueue_reminders(first, 24, Severity::Critical, &mut build)
            .expect("critical reminders"),
        1,
        "critical-only threshold queues only the critical finding"
    );
    assert_eq!(
        store
            .enqueue_reminders(first, 24, Severity::Medium, &mut build)
            .expect("high reminders"),
        1,
        "high finding is queued once; critical was just notified"
    );
    assert_eq!(
        store
            .enqueue_reminders(first, 24, Severity::Medium, &mut build)
            .expect("dedup"),
        0
    );
    let high = store
        .findings_filtered(&FindingFilter {
            rule_id: Some("NET-002".to_owned()),
            ..FindingFilter::default()
        })
        .expect("findings")
        .0
        .remove(0);
    assert_eq!(high.last_notified_at, Some(first));
    let jobs = store.outbox_jobs(10).expect("outbox");
    assert_eq!(jobs.len(), 2);
    assert!(jobs.iter().all(|job| job.kind == "reminder"));
    assert!(
        jobs.iter()
            .all(|job| job.event_type.as_deref() == Some("reminder"))
    );
    assert!(jobs.iter().all(|job| job.scan_id.is_none()));

    let later = t0 + ChronoDuration::hours(26);
    assert_eq!(
        store
            .enqueue_reminders(later, 24, Severity::Medium, &mut build)
            .expect("later reminders"),
        2,
        "high and critical both qualify after the interval; low never does"
    );
}

#[test]
fn filters_are_parameterized_paginated_and_order_by_severity() {
    let mut store = Store::open_in_memory().expect("store");
    let t0 = fixed_time();
    let scan = seed_scan(&mut store, t0);
    let hostile_summary = "Hostile summary '; DROP TABLE findings; -- <script>alert(1)</script>";
    let drafts = vec![
        draft(
            "NET-002",
            Severity::High,
            "tcp|0.0.0.0:8080",
            hostile_summary,
        ),
        draft(
            "FW-001",
            Severity::Low,
            "firewall_profile|domain",
            "Firewall disabled",
        ),
        draft(
            "AUTH-001",
            Severity::Medium,
            "auth|4625",
            "Repeated logon failures",
        ),
        draft(
            "X' OR '1'='1",
            Severity::Critical,
            "'); DROP TABLE findings; --",
            "SQL payload stored as data",
        ),
    ];
    let created = apply(
        &mut store,
        scan,
        t0,
        &drafts,
        &["NET-002", "FW-001", "AUTH-001"],
        false,
    );
    assert_eq!(created.new, 4);

    let all = store
        .findings_filtered(&FindingFilter::default())
        .expect("all findings");
    assert_eq!(all.1, 4);
    let severities: Vec<Severity> = all.0.iter().map(|finding| finding.severity).collect();
    assert_eq!(
        severities,
        vec![
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low
        ]
    );
    assert!(
        all.0
            .iter()
            .any(|finding| finding.summary == hostile_summary)
    );

    let injection = store
        .findings_filtered(&FindingFilter {
            rule_id: Some("NET-002' OR '1'='1".to_owned()),
            ..FindingFilter::default()
        })
        .expect("injection filter");
    assert_eq!(injection.1, 0);
    assert!(injection.0.is_empty());

    let payload_rule = store
        .findings_filtered(&FindingFilter {
            rule_id: Some("X' OR '1'='1".to_owned()),
            ..FindingFilter::default()
        })
        .expect("payload rule filter");
    assert_eq!(payload_rule.1, 1);
    assert_eq!(payload_rule.0[0].rule_id, "X' OR '1'='1");
    assert_eq!(payload_rule.0[0].entity_key, "'); DROP TABLE findings; --");

    let total: i64 = store
        .conn
        .query_row("SELECT COUNT(*) FROM findings", [], |row| row.get(0))
        .expect("count");
    assert_eq!(total, 4, "findings table must survive SQL payloads");

    let high = store
        .findings_filtered(&FindingFilter {
            severity: Some(Severity::High),
            ..FindingFilter::default()
        })
        .expect("high filter");
    assert_eq!(high.1, 1);
    assert_eq!(high.0[0].rule_id, "NET-002");
    let new_only = store
        .findings_filtered(&FindingFilter {
            status: Some(FindingStatus::New),
            ..FindingFilter::default()
        })
        .expect("status filter");
    assert_eq!(new_only.1, 4);
    let resolved = store
        .findings_filtered(&FindingFilter {
            status: Some(FindingStatus::Resolved),
            ..FindingFilter::default()
        })
        .expect("resolved filter");
    assert_eq!(resolved.1, 0);
    let future = store
        .findings_filtered(&FindingFilter {
            from: Some(t0 + ChronoDuration::days(1)),
            ..FindingFilter::default()
        })
        .expect("future filter");
    assert_eq!(future.1, 0);
    let bounded = store
        .findings_filtered(&FindingFilter {
            from: Some(t0),
            to: Some(t0),
            ..FindingFilter::default()
        })
        .expect("bounded filter");
    assert_eq!(bounded.1, 4);

    let page1 = store
        .findings_filtered(&FindingFilter {
            limit: 2,
            offset: 0,
            ..FindingFilter::default()
        })
        .expect("page 1");
    assert_eq!(page1.1, 4);
    assert_eq!(page1.0.len(), 2);
    assert_eq!(page1.0[0].severity, Severity::Critical);
    let page2 = store
        .findings_filtered(&FindingFilter {
            limit: 2,
            offset: 2,
            ..FindingFilter::default()
        })
        .expect("page 2");
    assert_eq!(page2.1, 4);
    assert_eq!(page2.0.len(), 2);
    assert_eq!(page2.0[0].severity, Severity::Medium);
    let clamped = store
        .findings_filtered(&FindingFilter {
            limit: 0,
            offset: 0,
            ..FindingFilter::default()
        })
        .expect("clamped");
    assert_eq!(clamped.0.len(), 1, "limit is clamped to at least 1");
    let far = store
        .findings_filtered(&FindingFilter {
            limit: 10,
            offset: 1_000_000,
            ..FindingFilter::default()
        })
        .expect("far page");
    assert!(far.0.is_empty());
    assert_eq!(far.1, 4);
}

#[test]
fn severity_and_change_counts_reflect_lifecycle_events() {
    let mut store = Store::open_in_memory().expect("store");
    let t0 = fixed_time();
    let scan = seed_scan(&mut store, t0);
    let drafts = vec![
        draft("NET-002", Severity::High, "tcp|0.0.0.0:8080", "Listener"),
        draft(
            "FW-001",
            Severity::Low,
            "firewall_profile|domain",
            "Firewall disabled",
        ),
    ];
    apply(&mut store, scan, t0, &drafts, &["NET-002", "FW-001"], false);
    let counts = store.active_severity_counts().expect("active counts");
    assert_eq!(counts.high, 1);
    assert_eq!(counts.low, 1);
    assert_eq!(counts.total, 2);
    let changes = store.change_counts(t0).expect("change counts");
    assert_eq!(changes.new, 2);
    assert_eq!(changes.total(), 2);

    let t1 = t0 + ChronoDuration::minutes(1);
    let resolved = apply(
        &mut store,
        scan,
        t1,
        &[drafts[0].clone()],
        &["NET-002", "FW-001"],
        false,
    );
    assert_eq!(resolved.resolved, 1);
    let active = store.active_severity_counts().expect("active counts");
    assert_eq!(active.total, 1);
    assert_eq!(active.high, 1);
    assert_eq!(store.severity_counts(true).expect("all counts").total, 2);
    assert_eq!(
        store
            .severity_counts(false)
            .expect("unresolved counts")
            .total,
        1
    );
    let changes = store.change_counts(t0).expect("change counts");
    assert_eq!(changes.new, 2);
    assert_eq!(changes.resolved, 1);
    let events = store.recent_finding_events(t0, 10).expect("events");
    assert_eq!(events.len(), 3);
    let active_list = store.active_findings(10).expect("active list");
    assert_eq!(active_list.len(), 1);
    assert_eq!(active_list[0].severity, Severity::High);
    assert_eq!(store.active_findings(0).expect("clamped list").len(), 1);
    let incident = &active_list[0].incident_id;
    let related = store.findings_for_incident(incident).expect("incident");
    assert!(!related.is_empty());
    assert!(
        related
            .iter()
            .all(|finding| finding.incident_id == *incident)
    );
}

#[test]
fn scan_lifecycle_marks_interrupted_scans_failed_and_tracks_coverage() {
    let mut store = Store::open_in_memory().expect("store");
    let t0 = fixed_time();
    let scan = store
        .start_scan(ScanKind::Startup, t0, "full", "device-1", Platform::Windows)
        .expect("start scan");
    let interrupted = store.scan_by_id(scan).expect("scan").expect("row");
    assert_eq!(interrupted.status, ScanRunStatus::Failed);
    assert_eq!(interrupted.finished_at, None);

    store
        .record_collector_run(
            scan,
            "listening_ports",
            CollectorStatus::Partial,
            t0,
            t0 + ChronoDuration::seconds(2),
            3,
            &[CollectorError::new(
                "ownership_unavailable",
                "some processes could not be mapped",
            )],
        )
        .expect("collector run");
    store
        .finish_scan(
            scan,
            t0 + ChronoDuration::seconds(3),
            ScanRunStatus::Partial,
            2,
            1,
            Some("Windows 11 Pro"),
            Some("24H2"),
            "1/2 collectors succeeded",
        )
        .expect("finish");
    assert_eq!(
        store
            .mark_interrupted_scans(t0 + ChronoDuration::minutes(1))
            .expect("mark"),
        0,
        "finished scans are untouched"
    );
    let runs = store.collector_runs(scan).expect("runs");
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].status, CollectorStatus::Partial);
    assert_eq!(runs[0].errors[0].code, "ownership_unavailable");
    assert_eq!(runs[0].item_count, 3);
    assert_eq!(
        store
            .latest_scan_of_kinds(&[ScanKind::Startup])
            .expect("latest by kind")
            .expect("scan")
            .id,
        scan
    );
    assert_eq!(
        store.latest_scan().expect("latest").expect("scan").status,
        ScanRunStatus::Partial
    );
    assert!(
        store
            .latest_scan_of_kinds(&[ScanKind::Hourly])
            .expect("no hourly")
            .is_none()
    );
    assert!(
        store
            .latest_scan_of_kinds(&[])
            .expect("empty kinds")
            .is_none()
    );

    let unfinished = store
        .start_scan(
            ScanKind::Hourly,
            t0 + ChronoDuration::minutes(2),
            "full",
            "device-1",
            Platform::Windows,
        )
        .expect("start second scan");
    let marked_at = t0 + ChronoDuration::minutes(3);
    assert_eq!(store.mark_interrupted_scans(marked_at).expect("mark"), 1);
    let interrupted = store.scan_by_id(unfinished).expect("scan").expect("row");
    assert_eq!(interrupted.status, ScanRunStatus::Failed);
    assert_eq!(interrupted.finished_at, Some(marked_at));
    assert_eq!(
        interrupted.summary.as_deref(),
        Some("scan was interrupted before completion")
    );
}

#[test]
fn health_feed_observations_and_audit_roundtrip() {
    let mut store = Store::open_in_memory().expect("store");
    let t0 = fixed_time();
    assert!(store.health().expect("health").is_none());
    assert!(store.feed_state().expect("feed").is_none());

    store
        .start_health(t0, "starting", Some("booting"))
        .expect("start health");
    let health = store.health().expect("health").expect("row");
    assert_eq!(health.status, "starting");
    assert_eq!(health.agent_started_at, Some(t0));
    assert_eq!(health.last_heartbeat_at, Some(t0));

    store
        .heartbeat(
            t0 + ChronoDuration::seconds(30),
            "degraded",
            Some("collector x failed"),
        )
        .expect("heartbeat");
    let full_at = t0 + ChronoDuration::seconds(31);
    store
        .record_full_scan_finished(full_at, "partial")
        .expect("full finish");
    let port_at = t0 + ChronoDuration::seconds(32);
    store
        .record_port_scan_finished(port_at)
        .expect("port finish");
    let health = store.health().expect("health").expect("row");
    assert_eq!(health.status, "degraded");
    assert_eq!(health.last_full_scan_at, Some(full_at));
    assert_eq!(health.last_port_scan_at, Some(port_at));
    assert_eq!(health.last_heartbeat_at, Some(port_at));
    assert_eq!(health.agent_started_at, Some(t0), "start time is preserved");

    let feed = FeedState {
        source: "local_file".to_owned(),
        status: "fresh".to_owned(),
        last_attempt_at: Some(t0),
        last_success_at: Some(t0),
        advisory_count: 7,
        stale: false,
        error: None,
        updated_at: t0,
    };
    store.save_feed_state(&feed).expect("save feed");
    assert_eq!(store.feed_state().expect("feed"), Some(feed.clone()));
    let updated = FeedState {
        status: "stale_cache".to_owned(),
        stale: true,
        error: Some("offline".to_owned()),
        advisory_count: 6,
        updated_at: t0 + ChronoDuration::minutes(5),
        ..feed
    };
    store.save_feed_state(&updated).expect("update feed");
    assert_eq!(store.feed_state().expect("feed"), Some(updated));

    store
        .record_observation(None, "sockets", "snapshot", &json!({"items": [1, 2]}), t0)
        .expect("old obs");
    let newer = t0 + ChronoDuration::minutes(1);
    store
        .record_observation(None, "sockets", "snapshot", &json!({"items": [3]}), newer)
        .expect("new obs");
    let latest = store
        .latest_observation("sockets", "snapshot")
        .expect("latest")
        .expect("obs");
    assert_eq!(latest.observed_at, newer);
    assert_eq!(latest.data["items"], json!([3]));
    assert!(
        store
            .latest_observation("sockets", "missing")
            .expect("none")
            .is_none()
    );

    store
        .record_audit("first", "test", "a", &json!({"n": 1}), t0)
        .expect("audit 1");
    store
        .record_audit("second", "test", "b", &json!({"n": 2}), newer)
        .expect("audit 2");
    let audit = store.audit_entries(10).expect("audit");
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[0].event_type, "second");
    assert_eq!(audit[0].detail["n"], 2);
    assert_eq!(audit[1].event_type, "first");
}

#[test]
fn cleanup_dry_run_and_actual_retention_counts() {
    let mut store = Store::open_in_memory().expect("store");
    let t_old = Utc
        .with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
        .single()
        .expect("time");
    let t_mid = t_old + ChronoDuration::hours(1);
    let t_resolved = t_old + ChronoDuration::hours(2);
    let now = Utc
        .with_ymd_and_hms(2026, 1, 10, 12, 0, 0)
        .single()
        .expect("now");

    let scan = store
        .start_scan(ScanKind::Hourly, t_old, "full", "device", Platform::Windows)
        .expect("scan");
    store
        .finish_scan(
            scan,
            t_mid,
            ScanRunStatus::Success,
            1,
            1,
            Some("Windows"),
            Some("11"),
            "ok",
        )
        .expect("finish");
    store
        .record_collector_run(
            scan,
            "listening_ports",
            CollectorStatus::Success,
            t_old,
            t_mid,
            0,
            &[],
        )
        .expect("collector");
    store
        .record_observation(
            Some(scan),
            "sockets",
            "snapshot",
            &json!({"items": []}),
            t_old,
        )
        .expect("old observation");
    let recent_at = now - ChronoDuration::hours(1);
    store
        .record_observation(None, "sockets", "recent", &json!({"items": []}), recent_at)
        .expect("recent observation");
    store
        .record_audit("old_audit", "test", "old", &json!({}), t_old)
        .expect("old audit");

    let finding_draft = draft("NET-002", Severity::High, "tcp|0.0.0.0:8080", "Listener");
    let rules: BTreeSet<String> = ["NET-002".to_owned()].into_iter().collect();
    let created = store
        .apply_detections(
            ApplyRequest {
                scan_id: scan,
                now: t_mid,
                drafts: &[finding_draft],
                resolvable_rules: &rules,
                alert_min_severity: Severity::Medium,
                notifications_enabled: true,
                deduplicate: true,
                coverage_complete: true,
                coverage_warning: "",
            },
            alert_content,
        )
        .expect("create finding");
    assert_eq!(created.new, 1);
    assert_eq!(created.alerts_queued, 1);
    let job_id = store.outbox_jobs(10).expect("outbox")[0].id;
    store
        .mark_outbox_delivered(job_id, t_mid)
        .expect("delivered");
    let resolved = apply(&mut store, scan, t_resolved, &[], &["NET-002"], false);
    assert_eq!(resolved.resolved, 1);
    let finding = store
        .findings_filtered(&FindingFilter::default())
        .expect("findings")
        .0
        .remove(0);
    assert_eq!(finding.status, FindingStatus::Resolved);
    assert_eq!(finding.resolved_at, Some(t_resolved));

    let expected = CleanupReport {
        dry_run: true,
        observations_deleted: 1,
        scans_deleted: 1,
        resolved_findings_deleted: 1,
        delivered_outbox_deleted: 1,
        audit_deleted: 1,
    };
    let dry = store.cleanup(7, now, true).expect("dry run");
    assert_eq!(dry, expected);
    assert_eq!(store.scans(10).expect("scans").len(), 1);
    assert_eq!(store.audit_entries(10).expect("audit").len(), 1);
    assert!(
        store
            .latest_observation("sockets", "snapshot")
            .expect("obs")
            .is_some()
    );
    assert_eq!(
        store
            .findings_filtered(&FindingFilter::default())
            .expect("findings")
            .1,
        1
    );
    assert_eq!(store.outbox_jobs(10).expect("outbox").len(), 1);

    let applied = store.cleanup(7, now, false).expect("apply cleanup");
    assert_eq!(
        applied,
        CleanupReport {
            dry_run: false,
            ..expected
        }
    );
    assert!(store.scans(10).expect("scans").is_empty());
    assert!(
        store
            .latest_observation("sockets", "snapshot")
            .expect("obs")
            .is_none()
    );
    assert!(
        store
            .latest_observation("sockets", "recent")
            .expect("obs")
            .is_some()
    );
    assert_eq!(
        store
            .findings_filtered(&FindingFilter::default())
            .expect("findings")
            .1,
        0
    );
    assert!(store.outbox_jobs(10).expect("outbox").is_empty());
    let audit = store.audit_entries(10).expect("audit");
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].event_type, "retention_cleanup");
    assert_eq!(audit[0].detail["observations_deleted"], 1);
    assert_eq!(audit[0].detail["resolved_findings_deleted"], 1);
    assert!(store.cleanup(0, now, true).is_err());
}

#[test]
fn concurrent_connections_serialize_writes_with_busy_timeout() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("concurrent.sqlite3");
    {
        let _store = Store::open(&path).expect("initialize database");
    }
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for worker in 0..2 {
        let path = path.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut store = Store::open(&path).expect("open worker connection");
            barrier.wait();
            let t0 = fixed_time();
            for index in 0..20 {
                store
                    .record_audit(
                        "concurrent_test",
                        "test",
                        &format!("worker-{worker}-{index}"),
                        &json!({"worker": worker, "index": index}),
                        t0 + ChronoDuration::milliseconds(index),
                    )
                    .expect("concurrent audit insert");
            }
        }));
    }
    for handle in handles {
        handle.join().expect("worker must not panic");
    }
    let store = Store::open(&path).expect("reopen");
    let entries = store.audit_entries(500).expect("audit");
    assert_eq!(entries.len(), 40);
    let worker0 = entries
        .iter()
        .filter(|entry| entry.entity_key.starts_with("worker-0-"))
        .count();
    let worker1 = entries
        .iter()
        .filter(|entry| entry.entity_key.starts_with("worker-1-"))
        .count();
    assert_eq!(worker0, 20);
    assert_eq!(worker1, 20);
}
