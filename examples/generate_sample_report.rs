//! Generate the redacted sample report shipped under `docs/samples/`.
//!
//! Run with:
//! `cargo run --example generate_sample_report -- docs/samples/sample-report.html`
//!
//! Every value is synthetic demo data; no live host telemetry is collected.

use std::env;
use std::path::PathBuf;

use chrono::{TimeZone, Utc};
use sentinel::model::{
    CollectorError, CollectorStatus, Confidence, EvidenceItem, FindingEventType, FindingRecord,
    FindingStatus, Platform, RiskFactor, ScanKind, ScanRunStatus, Severity, finding_fingerprint,
    incident_id_for,
};
use sentinel::reports::{ReportKind, ReportSnapshot, render_report, write_report_file};
use sentinel::storage::{
    ChangeCounts, CollectorRun, FeedState, FindingEventRecord, HealthRecord, ScanRun,
    SeverityCounts,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let output = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("docs/samples/sample-report.html"));
    let now = Utc
        .with_ymd_and_hms(2026, 1, 15, 12, 0, 0)
        .single()
        .expect("fixed timestamp");
    let started = now - chrono::Duration::seconds(4);

    let scan = ScanRun {
        id: 7,
        kind: ScanKind::Hourly,
        profile: "full".to_owned(),
        started_at: started,
        finished_at: Some(now),
        status: ScanRunStatus::Partial,
        device_label: "sample-laptop".to_owned(),
        platform: Platform::Ubuntu,
        os_name: Some("Ubuntu".to_owned()),
        os_version: Some("24.04 LTS".to_owned()),
        coverage_total: 8,
        coverage_success: 7,
        summary: Some(
            "7/8 collectors fully successful; auth log requires elevated read".to_owned(),
        ),
    };

    let collector_runs = vec![
        collector_run(1, "os", CollectorStatus::Success, 1, started, Vec::new()),
        collector_run(
            2,
            "network",
            CollectorStatus::Success,
            3,
            started,
            Vec::new(),
        ),
        collector_run(
            3,
            "processes",
            CollectorStatus::Success,
            142,
            started,
            Vec::new(),
        ),
        collector_run(
            4,
            "software",
            CollectorStatus::Success,
            812,
            started,
            Vec::new(),
        ),
        collector_run(
            5,
            "sockets",
            CollectorStatus::Success,
            9,
            started,
            Vec::new(),
        ),
        collector_run(
            6,
            "firewall",
            CollectorStatus::Success,
            12,
            started,
            Vec::new(),
        ),
        collector_run(
            7,
            "services",
            CollectorStatus::Success,
            6,
            started,
            Vec::new(),
        ),
        collector_run(
            8,
            "authentication_events",
            CollectorStatus::PermissionRequired,
            0,
            started,
            vec![CollectorError::new(
                "permission_required",
                "auth.log is not readable by the service account",
            )],
        ),
    ];

    let entity = "tcp|0.0.0.0:8080";
    let finding = FindingRecord {
        id: 42,
        fingerprint: finding_fingerprint("NET-002", entity),
        rule_id: "NET-002".to_owned(),
        title: "New non-loopback listener needs review".to_owned(),
        summary: "A newly observed TCP listener is bound to all interfaces on port 8080. \
                  Exposure is unusual for this baseline and needs review; it is not labeled malicious."
            .to_owned(),
        severity: Severity::High,
        confidence: Confidence::High,
        source: "sockets".to_owned(),
        entity_key: entity.to_owned(),
        status: FindingStatus::New,
        first_seen: started,
        last_seen: now,
        resolved_at: None,
        evidence: vec![
            EvidenceItem::new("protocol", "tcp"),
            EvidenceItem::new("local_address", "0.0.0.0:8080"),
            EvidenceItem::new("exposure", "all_interfaces"),
            EvidenceItem::new("owning_process", "example-web (pid 4321)"),
            EvidenceItem::new("firewall", "no matching deny rule observed"),
        ],
        remediation: vec![
            "Confirm the listener is expected and owned by an approved application.".to_owned(),
            "Prefer binding to 127.0.0.1 when remote access is not required.".to_owned(),
            "Record an explicit baseline approval with a reason if the listener is expected."
                .to_owned(),
        ],
        risk_score: 74,
        risk_factors: vec![
            RiskFactor {
                description: "Listener bound to all interfaces".to_owned(),
                points: 35,
            },
            RiskFactor {
                description: "Port not present in baseline".to_owned(),
                points: 25,
            },
            RiskFactor {
                description: "No matching inbound deny rule observed".to_owned(),
                points: 14,
            },
        ],
        risk_confidence: Confidence::Medium,
        incident_id: incident_id_for(&format!("socket:{entity}")),
        correlation_key: format!("socket:{entity}"),
        last_notified_at: None,
        suppression_reason: None,
        suppressed_until: None,
    };

    let events = vec![FindingEventRecord {
        id: 1,
        finding_id: 42,
        scan_id: Some(7),
        event_type: FindingEventType::New,
        from_severity: None,
        to_severity: Some(Severity::High),
        summary: "New finding recorded from hourly scan".to_owned(),
        created_at: now,
    }];

    let snapshot = ReportSnapshot {
        kind: ReportKind::Full,
        report_id: "sample-full-20260115".to_owned(),
        device_label: "sample-laptop".to_owned(),
        platform: Platform::Ubuntu,
        os_name: Some("Ubuntu".to_owned()),
        os_version: Some("24.04 LTS".to_owned()),
        generated_at: now,
        timezone: "UTC".to_owned(),
        scan: Some(scan),
        collector_runs,
        severity_counts: SeverityCounts {
            high: 1,
            total: 1,
            ..SeverityCounts::default()
        },
        findings: vec![finding],
        events,
        changes: Some(ChangeCounts {
            new: 1,
            ..ChangeCounts::default()
        }),
        feed_state: Some(FeedState {
            source: "local-file".to_owned(),
            status: "unavailable".to_owned(),
            last_attempt_at: Some(started),
            last_success_at: None,
            advisory_count: 0,
            stale: true,
            error: Some("no advisory feed configured".to_owned()),
            updated_at: now,
        }),
        health: Some(HealthRecord {
            agent_started_at: Some(started - chrono::Duration::hours(3)),
            last_heartbeat_at: Some(now),
            last_full_scan_at: Some(now),
            last_port_scan_at: Some(now),
            status: "degraded".to_owned(),
            detail: Some("authentication_events: permission_required".to_owned()),
            updated_at: now,
        }),
        extra_warnings: vec![
            "Sample report generated from synthetic demo data; it contains no live host telemetry."
                .to_owned(),
        ],
        interval_start: None,
    };

    let html = render_report(&snapshot);
    if output.exists() {
        std::fs::remove_file(&output)?;
    }
    write_report_file(&output, &html)?;
    println!("wrote {}", output.display());
    Ok(())
}

fn collector_run(
    id: i64,
    collector: &str,
    status: CollectorStatus,
    item_count: u32,
    at: chrono::DateTime<Utc>,
    errors: Vec<CollectorError>,
) -> CollectorRun {
    CollectorRun {
        id,
        scan_id: 7,
        collector: collector.to_owned(),
        status,
        started_at: at,
        finished_at: at + chrono::Duration::milliseconds(300),
        item_count,
        errors,
    }
}
