//! Continuous monitoring scheduler and background job operations (Phase 05).
//!
//! The scheduler wraps synchronous scan, reminder, summary, outbox, heartbeat,
//! and cleanup operations around the shared SQLite store. Background loops in
//! [`crate::app`] invoke these operations through `spawn_blocking` so blocking
//! Telegram/feed HTTP clients never run on an async worker thread.
//!
//! Overlap prevention is enforced with an atomic scan guard: if a scan is
//! already running, any additional full or lightweight scan request is skipped
//! and reported as `None` rather than queued or overlapped.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, Duration as ChronoDuration, Timelike, Utc};
use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::engine::{ScanOutcome, ScanProfile, TelemetrySource, run_scan};
use crate::model::{CollectorStatus, Platform, ScanKind, ScanRunStatus, Severity};
use crate::notifications::{
    HttpTelegramTransport, OutboxPassSummary, TelegramTransport, delivery_ready, process_outbox,
};
use crate::reports::{
    ReportKind, build_alert_message, build_summary_message, hourly_snapshot,
    hourly_summary_has_content, incident_snapshot, render_report, report_filename,
};
use crate::security::TelegramSecrets;
use crate::storage::{CleanupReport, LifecycleEvent, OutboxContent, StorageError, Store};
use crate::vulnerability::FeedManager;

/// Maximum deterministic jitter added to periodic schedules (seconds).
pub const MAX_SCHEDULE_JITTER_SECONDS: u64 = 30;
/// Heartbeat task interval (seconds).
pub const HEARTBEAT_INTERVAL_SECONDS: u64 = 30;
/// Outbox delivery poll interval (seconds).
pub const OUTBOX_INTERVAL_SECONDS: u64 = 10;
/// Reminder evaluation interval (seconds).
pub const REMINDER_INTERVAL_SECONDS: u64 = 300;
/// Hourly summary boundary check interval (seconds).
pub const SUMMARY_CHECK_INTERVAL_SECONDS: u64 = 60;
/// Retention cleanup interval (hours).
pub const CLEANUP_INTERVAL_HOURS: u64 = 24;

/// Collection/implementation status.
pub fn status() -> CollectorStatus {
    CollectorStatus::Success
}

/// Deterministic, bounded schedule jitter in seconds.
///
/// The same `(seed, cycle)` always produces the same jitter, so tests are
/// reproducible while production loops avoid lock-step restarts. The result is
/// in `0..=max_seconds`.
pub fn deterministic_jitter_seconds(seed: &str, cycle: u64, max_seconds: u64) -> u64 {
    if max_seconds == 0 {
        return 0;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"sentinel-schedule-jitter|");
    hasher.update(seed.as_bytes());
    hasher.update(b"|");
    hasher.update(cycle.to_le_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(bytes) % (max_seconds + 1)
}

/// Delay before the next full scan: configured interval plus bounded
/// deterministic jitter for the given cycle number.
pub fn full_scan_delay(interval_minutes: u32, seed: &str, cycle: u64) -> std::time::Duration {
    let interval_seconds = u64::from(interval_minutes.max(1)).saturating_mul(60);
    let jitter = deterministic_jitter_seconds(seed, cycle, MAX_SCHEDULE_JITTER_SECONDS);
    std::time::Duration::from_secs(interval_seconds.saturating_add(jitter))
}

/// UTC start of the hour containing `now`.
pub fn hour_floor(now: DateTime<Utc>) -> DateTime<Utc> {
    now.with_minute(0)
        .and_then(|value| value.with_second(0))
        .and_then(|value| value.with_nanosecond(0))
        .unwrap_or(now)
}

/// RAII guard that keeps the scheduler's scan slot acquired until dropped.
struct ScanSlotGuard {
    flag: Arc<AtomicBool>,
}

impl Drop for ScanSlotGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

/// Shared scheduler over a mutex-protected store and fixed dependencies.
#[derive(Clone)]
pub struct Scheduler {
    store: Arc<std::sync::Mutex<Store>>,
    config: Arc<Config>,
    source: Arc<dyn TelemetrySource>,
    feed: Arc<FeedManager>,
    secrets: TelegramSecrets,
    transport: Arc<dyn TelegramTransport>,
    scan_running: Arc<AtomicBool>,
}

impl Scheduler {
    /// Create a scheduler with the production Telegram transport.
    pub fn new(
        store: Arc<std::sync::Mutex<Store>>,
        config: Arc<Config>,
        source: Arc<dyn TelemetrySource>,
        feed: Arc<FeedManager>,
        secrets: TelegramSecrets,
    ) -> Self {
        Self::with_transport(
            store,
            config,
            source,
            feed,
            secrets,
            Arc::new(HttpTelegramTransport::new()),
        )
    }

    /// Create a scheduler with an explicit Telegram transport (for tests).
    pub fn with_transport(
        store: Arc<std::sync::Mutex<Store>>,
        config: Arc<Config>,
        source: Arc<dyn TelemetrySource>,
        feed: Arc<FeedManager>,
        secrets: TelegramSecrets,
        transport: Arc<dyn TelegramTransport>,
    ) -> Self {
        Self {
            store,
            config,
            source,
            feed,
            secrets,
            transport,
            scan_running: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Shared configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Whether a scan (any profile) currently owns the scan slot.
    pub fn is_scan_running(&self) -> bool {
        self.scan_running.load(Ordering::Acquire)
    }

    fn begin_scan(&self) -> Option<ScanSlotGuard> {
        self.scan_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| ScanSlotGuard {
                flag: Arc::clone(&self.scan_running),
            })
    }

    fn lock_store(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Run a full scan unless another scan is already in progress.
    ///
    /// Returns `Ok(None)` when skipped because of the non-overlap guard.
    pub fn run_full_scan(
        &self,
        kind: ScanKind,
        now: DateTime<Utc>,
    ) -> Result<Option<ScanOutcome>, StorageError> {
        self.run_profile(kind, ScanProfile::Full, now)
    }

    /// Run a lightweight port or process scan unless another scan is running.
    ///
    /// Returns `Ok(None)` when skipped because of the non-overlap guard.
    pub fn run_light_scan(
        &self,
        kind: ScanKind,
        profile: ScanProfile,
        now: DateTime<Utc>,
    ) -> Result<Option<ScanOutcome>, StorageError> {
        if profile == ScanProfile::Full {
            return self.run_profile(kind, ScanProfile::Full, now);
        }
        self.run_profile(kind, profile, now)
    }

    fn run_profile(
        &self,
        kind: ScanKind,
        profile: ScanProfile,
        now: DateTime<Utc>,
    ) -> Result<Option<ScanOutcome>, StorageError> {
        let Some(_guard) = self.begin_scan() else {
            tracing::debug!(
                profile = profile.as_str(),
                "scan request skipped because another scan is already running"
            );
            return Ok(None);
        };
        let mut store = self.lock_store();
        let result = run_scan(
            &mut store,
            &self.config,
            &self.source,
            &self.feed,
            kind,
            profile,
            now,
        );
        match result {
            Ok(outcome) => {
                match profile {
                    ScanProfile::Full => {
                        store.record_full_scan_finished(now, outcome.status.as_str())?;
                    }
                    ScanProfile::Ports => {
                        store.record_port_scan_finished(now)?;
                    }
                    ScanProfile::Processes => {}
                }
                tracing::info!(
                    scan_id = outcome.scan_id,
                    kind = kind.as_str(),
                    profile = profile.as_str(),
                    status = outcome.status.as_str(),
                    coverage = format!("{}/{}", outcome.coverage_success, outcome.coverage_total),
                    findings_new = outcome.apply.new,
                    findings_changed = outcome.apply.changed,
                    findings_resolved = outcome.apply.resolved,
                    alerts_queued = outcome.apply.alerts_queued,
                    "scheduled scan completed"
                );
                Ok(Some(outcome))
            }
            Err(err) => {
                let detail = format!("scheduled {} scan failed: {err}", profile.as_str());
                let _ = store.heartbeat(now, "degraded", Some(&detail));
                tracing::error!(
                    profile = profile.as_str(),
                    error = %err,
                    "scheduled scan failed before completion"
                );
                Err(err)
            }
        }
    }

    /// Update the agent heartbeat while preserving degraded state.
    pub fn heartbeat(&self, now: DateTime<Utc>) -> Result<(), StorageError> {
        let mut store = self.lock_store();
        let previous = store.health()?;
        match previous {
            Some(health) if health.status == "degraded" => {
                let detail = health
                    .detail
                    .clone()
                    .unwrap_or_else(|| "monitoring is running with incomplete coverage".to_owned());
                store.heartbeat(now, "degraded", Some(&detail))
            }
            _ => store.heartbeat(
                now,
                "running",
                Some("scheduler heartbeat; monitoring loop active"),
            ),
        }
    }

    /// Queue reminder notifications for unresolved high/critical findings.
    pub fn run_reminders(&self, now: DateTime<Utc>) -> Result<usize, StorageError> {
        if !self.config.telegram.enabled {
            return Ok(0);
        }
        let mut store = self.lock_store();
        let scan = store.latest_scan()?;
        let runs = match &scan {
            Some(scan) => store.collector_runs(scan.id)?,
            None => Vec::new(),
        };
        let feed_state = store.feed_state()?;
        let platform = scan
            .as_ref()
            .map(|scan| scan.platform)
            .unwrap_or_else(Platform::detect);
        let os_name = scan.as_ref().and_then(|scan| scan.os_name.clone());
        let os_version = scan.as_ref().and_then(|scan| scan.os_version.clone());
        let config = Arc::clone(&self.config);
        let reminder_interval = self.config.alerts.reminder_interval_hours;
        let min_severity = self.config.alerts.minimum_severity;
        let queued = store.enqueue_reminders(
            now,
            reminder_interval,
            min_severity,
            |event: &LifecycleEvent<'_>| {
                build_reminder_outbox(
                    &config,
                    platform,
                    os_name.as_deref(),
                    os_version.as_deref(),
                    scan.as_ref(),
                    &runs,
                    feed_state.clone(),
                    event,
                    now,
                )
            },
        )?;
        if queued > 0 {
            tracing::info!(queued, "reminder notifications queued");
        }
        Ok(queued)
    }

    /// Build and queue an hourly summary report if it has content (or empty
    /// summaries are explicitly enabled) and Telegram is enabled.
    pub fn run_hourly_summary(
        &self,
        now: DateTime<Utc>,
        interval_start: DateTime<Utc>,
    ) -> Result<bool, StorageError> {
        if !self.config.telegram.enabled || !self.config.alerts.send_hourly_summary {
            return Ok(false);
        }
        let mut store = self.lock_store();
        let snapshot = hourly_snapshot(&store, &self.config, now, interval_start)?;
        if !hourly_summary_has_content(&snapshot, self.config.alerts.send_empty_hourly_summary) {
            tracing::debug!(
                "hourly summary skipped: no content in window and empty summaries disabled"
            );
            return Ok(false);
        }
        let html = render_report(&snapshot);
        let filename = report_filename(ReportKind::Hourly, now, &snapshot.report_id);
        let message = build_summary_message(&snapshot, &filename);
        let scan_id = snapshot.scan.as_ref().map(|scan| scan.id);
        store.enqueue_summary_outbox("hourly_summary", scan_id, &message, &html, &filename, now)?;
        tracing::info!(scan_id = ?scan_id, filename = %filename, "hourly summary notification queued");
        Ok(true)
    }

    /// Deliver all due outbox jobs once. Skips work when Telegram delivery is
    /// disabled or credentials are incomplete.
    pub fn process_outbox_once(
        &self,
        now: DateTime<Utc>,
    ) -> Result<OutboxPassSummary, StorageError> {
        if !delivery_ready(self.config.telegram.enabled, &self.secrets) {
            return Ok(OutboxPassSummary::default());
        }
        let mut store = self.lock_store();
        let summary = process_outbox(&mut store, self.transport.as_ref(), &self.secrets, now)?;
        if summary.due > 0 {
            tracing::info!(
                due = summary.due,
                delivered = summary.delivered,
                retried = summary.retried,
                failed = summary.failed,
                "outbox delivery pass complete"
            );
        }
        Ok(summary)
    }

    /// Apply retention cleanup immediately.
    pub fn cleanup(
        &self,
        now: DateTime<Utc>,
        dry_run: bool,
    ) -> Result<CleanupReport, StorageError> {
        let mut store = self.lock_store();
        let report = store.cleanup(self.config.general.data_retention_days, now, dry_run)?;
        tracing::info!(
            dry_run,
            scans = report.scans_deleted,
            observations = report.observations_deleted,
            resolved_findings = report.resolved_findings_deleted,
            outbox = report.delivered_outbox_deleted,
            audit = report.audit_deleted,
            "retention cleanup applied"
        );
        Ok(report)
    }
}

#[allow(clippy::too_many_arguments)]
fn build_reminder_outbox(
    config: &Config,
    platform: Platform,
    os_name: Option<&str>,
    os_version: Option<&str>,
    scan: Option<&crate::storage::ScanRun>,
    runs: &[crate::storage::CollectorRun],
    feed_state: Option<crate::storage::FeedState>,
    event: &LifecycleEvent<'_>,
    now: DateTime<Utc>,
) -> Option<OutboxContent> {
    if event.finding.severity < Severity::High {
        return None;
    }
    let mut snapshot = incident_snapshot(
        config,
        platform,
        os_name,
        os_version,
        scan,
        runs,
        event.finding,
        &[],
        now,
    );
    snapshot.report_id = event.finding.incident_id.clone();
    snapshot.feed_state = feed_state;
    let mut warnings = snapshot.warnings();
    warnings.push(format!(
        "Reminder: this finding has remained unresolved since {} (UTC).",
        event
            .finding
            .first_seen
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    ));
    snapshot.extra_warnings = warnings;
    let html = render_report(&snapshot);
    let filename = report_filename(
        ReportKind::Incident,
        now,
        &format!("reminder-{}", event.finding.incident_id),
    );
    let os_text = match (os_name, os_version) {
        (Some(name), Some(version)) => format!("{name} {version}"),
        (Some(name), None) => name.to_owned(),
        _ => "OS information unavailable".to_owned(),
    };
    let message = build_alert_message(
        &config.general.device_name,
        platform.as_str(),
        &os_text,
        "reminder",
        event.finding,
        &filename,
    );
    Some(OutboxContent {
        kind: "reminder".to_owned(),
        message_text: message,
        html_content: html,
        attachment_filename: filename,
    })
}

/// Compute the completion window for an hourly summary finishing at `now`:
/// the previous whole UTC hour.
pub fn previous_hour_window(now: DateTime<Utc>) -> (DateTime<Utc>, DateTime<Utc>) {
    let floor = hour_floor(now);
    (floor - ChronoDuration::hours(1), floor)
}

/// Whether a full-scan health state should be considered degraded.
pub fn scan_status_is_healthy(status: ScanRunStatus) -> bool {
    status == ScanRunStatus::Success
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::sync::Mutex as StdMutex;

    use chrono::TimeZone;

    use crate::model::{
        AuthEvent, CollectorOutput, Confidence, DefenderStatus, EvidenceItem, FindingDraft,
        FirewallSnapshot, InstalledSoftware, NetworkInterface, OsInfo, ProcessInfo, ServiceState,
        SocketEntry,
    };
    use crate::notifications::DeliveryError;
    use crate::security::SecretString;
    use crate::storage::{ApplyRequest, OutboxJob, Store};
    use crate::vulnerability::FeedSettings;

    fn fixed_time() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).single().unwrap()
    }

    fn empty_feed() -> Arc<FeedManager> {
        Arc::new(FeedManager::with_parts(
            std::path::PathBuf::from("unused-feed-cache.json"),
            FeedSettings::default(),
            Box::new(StubFetcher),
            24,
        ))
    }

    struct StubFetcher;
    impl crate::vulnerability::FeedFetcher for StubFetcher {
        fn fetch(&self, _url: &str) -> Result<Vec<u8>, String> {
            Err("offline test".to_owned())
        }
    }

    #[derive(Default)]
    struct TestSource {
        fail_network: bool,
        sockets: Vec<SocketEntry>,
    }

    impl TelemetrySource for TestSource {
        fn platform(&self) -> Platform {
            Platform::Windows
        }
        fn collect_os_info(&self) -> CollectorOutput<OsInfo> {
            CollectorOutput::success(OsInfo {
                name: "Windows 11 Pro".to_owned(),
                version: "24H2".to_owned(),
                build: None,
                architecture: "x86_64".to_owned(),
                kernel: None,
                hostname: "test-host".to_owned(),
            })
        }
        fn collect_network_interfaces(&self) -> CollectorOutput<Vec<NetworkInterface>> {
            if self.fail_network {
                CollectorOutput::failed("network_failed", "simulated collector failure")
            } else {
                CollectorOutput::success(Vec::new())
            }
        }
        fn collect_processes(&self) -> CollectorOutput<Vec<ProcessInfo>> {
            CollectorOutput::success(Vec::new())
        }
        fn collect_installed_software(&self) -> CollectorOutput<Vec<InstalledSoftware>> {
            CollectorOutput::success(Vec::new())
        }
        fn collect_sockets(&self) -> CollectorOutput<Vec<SocketEntry>> {
            CollectorOutput::success(self.sockets.clone())
        }
        fn collect_auth_events(&self) -> CollectorOutput<Vec<AuthEvent>> {
            CollectorOutput::success(Vec::new())
        }
        fn collect_firewall(&self) -> CollectorOutput<FirewallSnapshot> {
            CollectorOutput::success(FirewallSnapshot {
                profiles: Vec::new(),
                rules: Vec::new(),
                rules_complete: false,
            })
        }
        fn collect_services(&self) -> CollectorOutput<Vec<ServiceState>> {
            CollectorOutput::success(Vec::new())
        }
        fn collect_defender(&self) -> CollectorOutput<DefenderStatus> {
            CollectorOutput::success(DefenderStatus::default())
        }
    }

    struct RecordingTransport {
        sent: StdMutex<Vec<String>>,
    }

    impl RecordingTransport {
        fn new() -> Self {
            Self {
                sent: StdMutex::new(Vec::new()),
            }
        }
    }

    impl TelegramTransport for RecordingTransport {
        fn send_message(
            &self,
            _bot_token: &SecretString,
            _chat_id: &SecretString,
            text: &str,
        ) -> Result<i64, DeliveryError> {
            self.sent.lock().unwrap().push(text.to_owned());
            Ok(1)
        }
        fn send_document(
            &self,
            _bot_token: &SecretString,
            _chat_id: &SecretString,
            filename: &str,
            html: &str,
        ) -> Result<i64, DeliveryError> {
            assert!(!html.contains("127.0.0.1:8787"));
            self.sent
                .lock()
                .unwrap()
                .push(format!("DOC:{filename}:{}", html.len()));
            Ok(2)
        }
    }

    fn test_config() -> Config {
        let mut config = Config::default();
        config.telegram.enabled = false;
        config.collectors.vulnerability_matching = false;
        config.alerts.send_hourly_summary = true;
        config
    }

    fn build_scheduler(
        store: Store,
        config: Config,
        source: TestSource,
        secrets: TelegramSecrets,
        transport: Arc<RecordingTransport>,
    ) -> Scheduler {
        Scheduler::with_transport(
            Arc::new(StdMutex::new(store)),
            Arc::new(config),
            Arc::new(source),
            empty_feed(),
            secrets,
            transport,
        )
    }

    fn no_secrets() -> TelegramSecrets {
        TelegramSecrets::default()
    }

    fn telegram_secrets() -> TelegramSecrets {
        TelegramSecrets::from_lookup(|key| match key {
            crate::security::ENV_TELEGRAM_BOT_TOKEN => Some("token-value".to_owned()),
            crate::security::ENV_TELEGRAM_CHAT_ID => Some("chat-value".to_owned()),
            _ => None,
        })
    }

    fn seed_finding(store: &mut Store, rule: &str, severity: Severity, now: DateTime<Utc>) -> i64 {
        let scan_id = store
            .start_scan(
                ScanKind::Hourly,
                now,
                "full",
                "test-laptop",
                Platform::Windows,
            )
            .expect("start scan");
        store
            .record_collector_run(
                scan_id,
                "listening_ports",
                CollectorStatus::Success,
                now,
                now,
                1,
                &[],
            )
            .expect("run");
        store
            .finish_scan(
                scan_id,
                now,
                ScanRunStatus::Success,
                1,
                1,
                Some("Windows 11 Pro"),
                Some("24H2"),
                "all collectors succeeded",
            )
            .expect("finish");
        let draft = FindingDraft {
            rule_id: rule.to_owned(),
            title: "Listening service bound beyond loopback".to_owned(),
            summary: "Listener on 0.0.0.0:8080".to_owned(),
            severity,
            confidence: Confidence::High,
            source: "listening_ports".to_owned(),
            entity_key: "tcp|0.0.0.0:8080".to_owned(),
            correlation_key: "socket:tcp|0.0.0.0:8080".to_owned(),
            evidence: vec![EvidenceItem::new("address", "0.0.0.0:8080")],
            remediation: vec!["Review the listener".to_owned()],
        };
        let drafts = vec![draft];
        let rules: BTreeSet<String> = drafts.iter().map(|item| item.rule_id.clone()).collect();
        store
            .apply_detections(
                ApplyRequest {
                    scan_id,
                    now,
                    drafts: &drafts,
                    resolvable_rules: &rules,
                    alert_min_severity: Severity::Medium,
                    notifications_enabled: false,
                    deduplicate: true,
                    coverage_complete: true,
                    coverage_warning: "",
                },
                |_| None,
            )
            .expect("apply");
        store.latest_scan().unwrap().unwrap().id
    }

    #[test]
    fn scheduler_reports_implemented_status() {
        assert_eq!(status(), CollectorStatus::Success);
    }

    #[test]
    fn schedule_jitter_is_deterministic_and_bounded() {
        for cycle in 0..50 {
            let a = deterministic_jitter_seconds("device-one", cycle, 30);
            let b = deterministic_jitter_seconds("device-one", cycle, 30);
            assert_eq!(a, b);
            assert!(a <= 30);
        }
        assert_eq!(deterministic_jitter_seconds("device", 0, 0), 0);
        let delay = full_scan_delay(60, "device-one", 3);
        assert!(delay.as_secs() >= 3600 && delay.as_secs() <= 3630);
    }

    #[test]
    fn hour_window_and_floor_are_utc_aligned() {
        let now = fixed_time();
        let floor = hour_floor(now);
        assert_eq!(floor.to_rfc3339(), "2026-01-02T03:00:00+00:00");
        let (start, end) = previous_hour_window(now);
        assert_eq!(start.to_rfc3339(), "2026-01-02T02:00:00+00:00");
        assert_eq!(end.to_rfc3339(), "2026-01-02T03:00:00+00:00");
    }

    #[test]
    fn overlapping_scan_requests_are_skipped_not_queued() {
        let config = test_config();
        let scheduler = build_scheduler(
            Store::open_in_memory().unwrap(),
            config,
            TestSource::default(),
            no_secrets(),
            Arc::new(RecordingTransport::new()),
        );
        let holding = scheduler.begin_scan().expect("first scan slot");
        assert!(scheduler.is_scan_running());
        let outcome = scheduler
            .run_full_scan(ScanKind::Hourly, fixed_time())
            .expect("no error");
        assert!(outcome.is_none(), "overlapping scan must be skipped");
        let light = scheduler
            .run_light_scan(ScanKind::Continuous, ScanProfile::Ports, fixed_time())
            .expect("no error");
        assert!(light.is_none(), "light scan must be skipped too");
        drop(holding);
        assert!(!scheduler.is_scan_running());
        let first = scheduler
            .run_full_scan(ScanKind::Hourly, fixed_time())
            .expect("no error")
            .expect("slot free");
        assert_eq!(first.kind, ScanKind::Hourly);
        let second = scheduler
            .run_full_scan(ScanKind::Hourly, fixed_time())
            .expect("no error");
        assert!(
            second.is_some(),
            "slot must be released after scan completion"
        );
    }

    #[test]
    fn failed_collector_yields_partial_scan_and_degraded_health() {
        let mut config = test_config();
        config.collectors.network = true;
        config.collectors.processes = false;
        config.collectors.software_inventory = false;
        config.collectors.listening_ports = false;
        config.collectors.firewall = false;
        config.collectors.authentication_events = false;
        let scheduler = build_scheduler(
            Store::open_in_memory().unwrap(),
            config,
            TestSource {
                fail_network: true,
                sockets: Vec::new(),
            },
            no_secrets(),
            Arc::new(RecordingTransport::new()),
        );
        let outcome = scheduler
            .run_full_scan(ScanKind::Hourly, fixed_time())
            .expect("scan")
            .expect("outcome");
        assert_eq!(outcome.status, ScanRunStatus::Partial);
        assert!(outcome.coverage_success < outcome.coverage_total);
        assert!(outcome.collector_runs.iter().any(|run| {
            run.collector == "network_interfaces"
                && run.status == CollectorStatus::Failed
                && run.errors.iter().any(|err| err.code == "network_failed")
        }));
        let store = scheduler.lock_store();
        let health = store.health().unwrap().expect("health row");
        assert_eq!(health.status, "degraded");
        assert!(health.last_full_scan_at.is_some());
        assert!(health.detail.unwrap_or_default().contains("partial"));
        drop(store);
        scheduler.heartbeat(fixed_time()).expect("heartbeat");
        let store = scheduler.lock_store();
        let health = store.health().unwrap().expect("health row");
        assert_eq!(
            health.status, "degraded",
            "heartbeat must not clear degraded state"
        );
    }

    #[test]
    fn reminders_are_queued_for_high_findings_and_deduplicated_by_interval() {
        let mut config = test_config();
        config.telegram.enabled = true;
        let mut store = Store::open_in_memory().unwrap();
        let now = fixed_time();
        seed_finding(&mut store, "NET-002", Severity::High, now);
        let transport = Arc::new(RecordingTransport::new());
        let scheduler = build_scheduler(
            store,
            config,
            TestSource::default(),
            telegram_secrets(),
            transport,
        );

        assert_eq!(scheduler.run_reminders(now).expect("reminders"), 1);
        assert_eq!(
            scheduler.run_reminders(now).expect("reminders"),
            0,
            "reminder must not repeat within the configured interval"
        );
        {
            let store = scheduler.lock_store();
            let jobs = store.outbox_jobs(10).unwrap();
            assert_eq!(jobs.len(), 1);
            assert_eq!(jobs[0].kind, "reminder");
            assert!(!jobs[0].message_text.to_ascii_lowercase().contains("http"));
            assert!(!jobs[0].html_content.contains("127.0.0.1:8787"));
            assert!(jobs[0].html_content.contains("<html"));
        }
        let later = now + ChronoDuration::hours(25);
        assert_eq!(scheduler.run_reminders(later).expect("reminders"), 1);

        let pass = scheduler.process_outbox_once(later).expect("outbox");
        assert_eq!(pass.due, 2);
        assert_eq!(pass.delivered, 2);
    }

    #[test]
    fn hourly_summary_respects_content_policy_and_never_links_dashboard() {
        let mut config = test_config();
        config.telegram.enabled = true;
        let mut store = Store::open_in_memory().unwrap();
        let now = fixed_time();
        seed_finding(&mut store, "NET-002", Severity::High, now);
        let transport = Arc::new(RecordingTransport::new());
        let scheduler = build_scheduler(
            store,
            config.clone(),
            TestSource::default(),
            telegram_secrets(),
            transport,
        );
        assert!(
            scheduler
                .run_hourly_summary(now, now - ChronoDuration::hours(1))
                .expect("summary")
        );
        let pass = scheduler.process_outbox_once(now).expect("outbox");
        assert_eq!(pass.delivered, 1);
        {
            let store = scheduler.lock_store();
            let jobs = store.outbox_jobs(10).unwrap();
            assert_eq!(jobs.len(), 1);
            let job: &OutboxJob = &jobs[0];
            assert_eq!(job.kind, "hourly_summary");
            assert!(job.message_text.starts_with("Sentinel hourly summary"));
            assert!(job.message_text.contains("Absent") || job.message_text.contains("Absence"));
            assert!(job.message_text.contains("UTC"));
            assert!(!job.message_text.contains("http://"));
            assert!(!job.message_text.contains("https://"));
            assert!(!job.html_content.contains("127.0.0.1:8787"));
            assert!(job.attachment_filename.ends_with(".html"));
        }

        // Empty database with empty summaries disabled: nothing queued.
        let scheduler = build_scheduler(
            Store::open_in_memory().unwrap(),
            config.clone(),
            TestSource::default(),
            telegram_secrets(),
            Arc::new(RecordingTransport::new()),
        );
        assert!(
            !scheduler
                .run_hourly_summary(now, now - ChronoDuration::hours(1))
                .expect("summary")
        );

        // Explicitly requested empty summary is queued.
        let mut empty_config = config;
        empty_config.alerts.send_empty_hourly_summary = true;
        let scheduler = build_scheduler(
            Store::open_in_memory().unwrap(),
            empty_config,
            TestSource::default(),
            telegram_secrets(),
            Arc::new(RecordingTransport::new()),
        );
        assert!(
            scheduler
                .run_hourly_summary(now, now - ChronoDuration::hours(1))
                .expect("summary")
        );
    }

    #[test]
    fn outbox_is_skipped_when_telegram_disabled_or_credentials_missing() {
        let mut store = Store::open_in_memory().unwrap();
        let now = fixed_time();
        store
            .enqueue_summary_outbox(
                "manual",
                None,
                "message",
                "<html><body>report</body></html>",
                "manual.html",
                now,
            )
            .unwrap();
        let config = test_config(); // telegram disabled
        let transport = Arc::new(RecordingTransport::new());
        let scheduler = build_scheduler(
            store,
            config,
            TestSource::default(),
            no_secrets(),
            Arc::clone(&transport),
        );
        let pass = scheduler.process_outbox_once(now).unwrap();
        assert_eq!(pass.due, 0);
        assert!(transport.sent.lock().unwrap().is_empty());

        let mut config = test_config();
        config.telegram.enabled = true;
        let store = Store::open_in_memory().unwrap();
        let scheduler = build_scheduler(
            store,
            config,
            TestSource::default(),
            no_secrets(),
            Arc::clone(&transport),
        );
        assert_eq!(scheduler.process_outbox_once(now).unwrap().due, 0);
    }

    #[test]
    fn cleanup_reports_retention_counts() {
        let scheduler = build_scheduler(
            Store::open_in_memory().unwrap(),
            test_config(),
            TestSource::default(),
            no_secrets(),
            Arc::new(RecordingTransport::new()),
        );
        let report = scheduler.cleanup(fixed_time(), true).expect("cleanup");
        assert!(report.dry_run);
        assert_eq!(
            report,
            CleanupReport {
                dry_run: true,
                ..CleanupReport::default()
            }
        );
    }
}
