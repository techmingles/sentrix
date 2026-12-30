//! Scan engine: runs collectors with per-collector timeouts, records coverage
//! and observations, creates initial baselines, applies vulnerability feed
//! matching, runs deterministic detectors, and persists findings atomically.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use crate::collectors::{HostInventoryProvider, SecurityCollector, SocketCollector};
use crate::config::Config;
use crate::detectors::{DetectionInput, detect_all};
use crate::model::{
    AuthEvent, CollectorError, CollectorOutput, CollectorStatus, DefenderStatus, FindingEventType,
    FirewallSnapshot, InstalledSoftware, NetworkInterface, OsInfo, Platform, ProcessInfo, ScanKind,
    ScanRunStatus, ServiceState, SocketEntry,
};
use crate::reports::{
    ReportKind, build_alert_message, incident_snapshot, render_report, report_filename,
};
use crate::storage::{
    ApplyRequest, ApplySummary, CollectorRun, FeedState, ScanRun, StorageError, Store,
};
use crate::vulnerability::{FeedLoad, FeedManager, match_software};

/// Per-collector timeout used by the scan engine.
pub const COLLECTOR_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum number of items stored in one observation snapshot payload.
pub const MAX_OBSERVATION_ITEMS: usize = 500;

/// Scan profile determining which collectors run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScanProfile {
    /// All enabled collectors plus vuln matching.
    Full,
    /// Lightweight listening-port inventory.
    Ports,
    /// Lightweight process inventory.
    Processes,
}

impl ScanProfile {
    /// Wire/storage label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Ports => "ports",
            Self::Processes => "processes",
        }
    }
}

/// Abstract telemetry source used by the engine (native or fixture-based).
pub trait TelemetrySource: Send + Sync {
    /// Target platform.
    fn platform(&self) -> Platform;
    /// OS information.
    fn collect_os_info(&self) -> CollectorOutput<OsInfo>;
    /// Network interfaces.
    fn collect_network_interfaces(&self) -> CollectorOutput<Vec<NetworkInterface>>;
    /// Processes.
    fn collect_processes(&self) -> CollectorOutput<Vec<ProcessInfo>>;
    /// Installed software.
    fn collect_installed_software(&self) -> CollectorOutput<Vec<InstalledSoftware>>;
    /// Listening sockets.
    fn collect_sockets(&self) -> CollectorOutput<Vec<SocketEntry>>;
    /// Authentication events.
    fn collect_auth_events(&self) -> CollectorOutput<Vec<AuthEvent>>;
    /// Firewall state.
    fn collect_firewall(&self) -> CollectorOutput<FirewallSnapshot>;
    /// Critical service states.
    fn collect_services(&self) -> CollectorOutput<Vec<ServiceState>>;
    /// Best-effort Defender status.
    fn collect_defender(&self) -> CollectorOutput<DefenderStatus>;
}

/// Native telemetry source backed by platform collectors.
pub struct SystemTelemetry {
    inventory: Box<dyn HostInventoryProvider>,
    sockets: Box<dyn SocketCollector>,
    security: Box<dyn SecurityCollector>,
}

impl Default for SystemTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemTelemetry {
    /// Create the native telemetry source for the compiled target.
    pub fn new() -> Self {
        Self {
            inventory: crate::platform::host_inventory_provider(),
            sockets: crate::platform::socket_collector(),
            security: crate::platform::security_collector(),
        }
    }
}

impl TelemetrySource for SystemTelemetry {
    fn platform(&self) -> Platform {
        self.inventory.platform()
    }

    fn collect_os_info(&self) -> CollectorOutput<OsInfo> {
        self.inventory.collect_os_info()
    }

    fn collect_network_interfaces(&self) -> CollectorOutput<Vec<NetworkInterface>> {
        self.inventory.collect_network_interfaces()
    }

    fn collect_processes(&self) -> CollectorOutput<Vec<ProcessInfo>> {
        self.inventory.collect_processes()
    }

    fn collect_installed_software(&self) -> CollectorOutput<Vec<InstalledSoftware>> {
        self.inventory.collect_installed_software()
    }

    fn collect_sockets(&self) -> CollectorOutput<Vec<SocketEntry>> {
        self.sockets.collect_sockets()
    }

    fn collect_auth_events(&self) -> CollectorOutput<Vec<AuthEvent>> {
        self.security.collect_auth_events()
    }

    fn collect_firewall(&self) -> CollectorOutput<FirewallSnapshot> {
        self.security.collect_firewall()
    }

    fn collect_services(&self) -> CollectorOutput<Vec<ServiceState>> {
        self.security.collect_services()
    }

    fn collect_defender(&self) -> CollectorOutput<DefenderStatus> {
        self.security.collect_defender()
    }
}

/// One collector invocation result before persistence.
#[derive(Debug, Clone)]
pub struct CollectorRecord {
    /// Collector name.
    pub collector: &'static str,
    /// Coverage status.
    pub status: CollectorStatus,
    /// Number of items collected.
    pub item_count: u32,
    /// Bounded errors.
    pub errors: Vec<CollectorError>,
}

impl CollectorRecord {
    fn from_output<T>(name: &'static str, output: &CollectorOutput<T>, item_count: u32) -> Self {
        Self {
            collector: name,
            status: output.status,
            item_count,
            errors: output.errors.clone(),
        }
    }
}

/// Result of one completed scan.
#[derive(Debug, Clone)]
pub struct ScanOutcome {
    /// Database scan ID.
    pub scan_id: i64,
    /// Scan kind.
    pub kind: ScanKind,
    /// Profile label.
    pub profile: String,
    /// Terminal scan status.
    pub status: ScanRunStatus,
    /// Enabled collector count.
    pub coverage_total: u32,
    /// Fully successful collector count.
    pub coverage_success: u32,
    /// Persisted collector runs.
    pub collector_runs: Vec<CollectorRun>,
    /// Finding lifecycle summary.
    pub apply: ApplySummary,
    /// Advisory feed state when vulnerability matching ran.
    pub feed_state: Option<FeedState>,
    /// Advisory matches evaluated (for observation/reporting).
    pub vulnerability_matches: u32,
    /// Ambiguous version comparisons skipped.
    pub vulnerability_ambiguous: u32,
    /// Whether an initial socket baseline was created in this scan.
    pub socket_baseline_created: bool,
    /// Whether an initial firewall-rule baseline was created in this scan.
    pub firewall_baseline_created: bool,
}

/// Run a closure with a hard timeout on a helper thread. Panics become a
/// `Failed` collector output instead of crashing the agent.
fn run_collector<T, F>(name: &'static str, timeout: Duration, f: F) -> CollectorOutput<T>
where
    T: Default + Send + 'static,
    F: FnOnce() -> CollectorOutput<T> + Send + 'static,
{
    let (sender, receiver) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name(format!("sentinel-collector-{name}"))
        .spawn(move || {
            let result = std::panic::catch_unwind(AssertUnwindSafe(f));
            let output = match result {
                Ok(output) => output,
                Err(_) => CollectorOutput::failed(
                    "collector_panicked",
                    format!("collector `{name}` panicked while collecting telemetry"),
                ),
            };
            let _ = sender.send(output);
        });
    if spawned.is_err() {
        return CollectorOutput::failed(
            "collector_spawn_failed",
            format!("collector `{name}` could not be started"),
        );
    }
    match receiver.recv_timeout(timeout) {
        Ok(output) => output,
        Err(RecvTimeoutError::Timeout) => CollectorOutput::failed(
            "collector_timeout",
            format!(
                "collector `{name}` exceeded the {} second timeout; coverage is incomplete",
                timeout.as_secs()
            ),
        ),
        Err(RecvTimeoutError::Disconnected) => CollectorOutput::failed(
            "collector_failed",
            format!("collector `{name}` stopped without returning a result"),
        ),
    }
}

fn call_source<T, F>(
    source: &Arc<dyn TelemetrySource>,
    name: &'static str,
    f: F,
) -> CollectorOutput<T>
where
    T: Default + Send + 'static,
    F: FnOnce(&dyn TelemetrySource) -> CollectorOutput<T> + Send + 'static,
{
    let source = Arc::clone(source);
    run_collector(name, COLLECTOR_TIMEOUT, move || f(source.as_ref()))
}

fn persist_run(
    store: &mut Store,
    scan_id: i64,
    run: &CollectorRecord,
    at: DateTime<Utc>,
) -> Result<(), StorageError> {
    store.record_collector_run(
        scan_id,
        run.collector,
        run.status,
        at,
        at,
        run.item_count,
        &run.errors,
    )
}

fn observe(
    store: &mut Store,
    scan_id: i64,
    kind: &str,
    data: Value,
    at: DateTime<Utc>,
) -> Result<(), StorageError> {
    store.record_observation(Some(scan_id), kind, "snapshot", &data, at)
}

fn is_permissive_inbound(rule: &crate::model::FirewallRule) -> bool {
    rule.enabled
        && rule.direction == crate::model::FirewallRuleDirection::Inbound
        && rule.action == crate::model::FirewallRuleAction::Allow
}

/// Execute one scan synchronously.
///
/// `now` is the logical scan timestamp in UTC. The engine never modifies host
/// state; it only observes, records, detects, and enqueues notifications.
pub fn run_scan(
    store: &mut Store,
    config: &Config,
    source: &Arc<dyn TelemetrySource>,
    feed_manager: &FeedManager,
    kind: ScanKind,
    profile: ScanProfile,
    now: DateTime<Utc>,
) -> Result<ScanOutcome, StorageError> {
    let platform = source.platform();
    let scan_id = store.start_scan(
        kind,
        now,
        profile.as_str(),
        &config.general.device_name,
        platform,
    )?;

    let mut runs: Vec<CollectorRecord> = Vec::new();

    let mut os_output: Option<CollectorOutput<OsInfo>> = None;
    let mut network_output: Option<CollectorOutput<Vec<NetworkInterface>>> = None;
    let mut process_output: Option<CollectorOutput<Vec<ProcessInfo>>> = None;
    let mut software_output: Option<CollectorOutput<Vec<InstalledSoftware>>> = None;
    let mut sockets_output: Option<CollectorOutput<Vec<SocketEntry>>> = None;
    let mut firewall_output: Option<CollectorOutput<FirewallSnapshot>> = None;
    let mut auth_output: Option<CollectorOutput<Vec<AuthEvent>>> = None;
    let mut services_output: Option<CollectorOutput<Vec<ServiceState>>> = None;
    let mut defender_output: Option<CollectorOutput<DefenderStatus>> = None;

    match profile {
        ScanProfile::Full => {
            let output = call_source(source, "os_info", |s| s.collect_os_info());
            runs.push(CollectorRecord::from_output("os_info", &output, 1));
            os_output = Some(output);

            if config.collectors.network {
                let output = call_source(source, "network_interfaces", |s| {
                    s.collect_network_interfaces()
                });
                runs.push(CollectorRecord::from_output(
                    "network_interfaces",
                    &output,
                    output.data.len() as u32,
                ));
                network_output = Some(output);
            }
            if config.collectors.processes {
                let output = call_source(source, "processes", |s| s.collect_processes());
                runs.push(CollectorRecord::from_output(
                    "processes",
                    &output,
                    output.data.len() as u32,
                ));
                process_output = Some(output);
            }
            if config.collectors.software_inventory {
                let output = call_source(source, "software_inventory", |s| {
                    s.collect_installed_software()
                });
                runs.push(CollectorRecord::from_output(
                    "software_inventory",
                    &output,
                    output.data.len() as u32,
                ));
                software_output = Some(output);
            }
            if config.collectors.listening_ports {
                let output = call_source(source, "listening_ports", |s| s.collect_sockets());
                runs.push(CollectorRecord::from_output(
                    "listening_ports",
                    &output,
                    output
                        .data
                        .iter()
                        .filter(|socket| socket.is_listening)
                        .count() as u32,
                ));
                sockets_output = Some(output);
            }
            if config.collectors.firewall {
                let output = call_source(source, "firewall", |s| s.collect_firewall());
                let rules_count = output.data.rules.len() as u32;
                runs.push(CollectorRecord::from_output(
                    "firewall",
                    &output,
                    rules_count,
                ));
                firewall_output = Some(output);

                let defender = call_source(source, "defender_status", |s| s.collect_defender());
                let defender_items =
                    usize::from(defender.data.real_time_protection_enabled.is_some())
                        + usize::from(defender.data.antimalware_enabled.is_some());
                runs.push(CollectorRecord::from_output(
                    "defender_status",
                    &defender,
                    defender_items as u32,
                ));
                defender_output = Some(defender);
            }
            if config.collectors.authentication_events {
                let output =
                    call_source(source, "authentication_events", |s| s.collect_auth_events());
                runs.push(CollectorRecord::from_output(
                    "authentication_events",
                    &output,
                    output.data.len() as u32,
                ));
                auth_output = Some(output);
            }
            let services = call_source(source, "services", |s| s.collect_services());
            runs.push(CollectorRecord::from_output(
                "services",
                &services,
                services.data.len() as u32,
            ));
            services_output = Some(services);
        }
        ScanProfile::Ports => {
            if config.collectors.listening_ports {
                let output = call_source(source, "listening_ports", |s| s.collect_sockets());
                runs.push(CollectorRecord::from_output(
                    "listening_ports",
                    &output,
                    output
                        .data
                        .iter()
                        .filter(|socket| socket.is_listening)
                        .count() as u32,
                ));
                sockets_output = Some(output);
            }
        }
        ScanProfile::Processes => {
            if config.collectors.processes {
                let output = call_source(source, "processes", |s| s.collect_processes());
                runs.push(CollectorRecord::from_output(
                    "processes",
                    &output,
                    output.data.len() as u32,
                ));
                process_output = Some(output);
            }
        }
    }

    // Persist collector coverage immediately so an interrupted later stage is
    // still auditable.
    for run in &runs {
        persist_run(store, scan_id, run, now)?;
    }

    // ------------------------------------------------------------------
    // Vulnerability matching
    // ------------------------------------------------------------------
    let mut vuln_matches: Option<Vec<crate::vulnerability::VulnerabilityMatch>> = None;
    let mut vuln_trustworthy = false;
    let mut vuln_feed_status = "disabled".to_owned();
    let mut feed_state: Option<FeedState> = None;
    let mut vuln_ambiguous = 0u32;
    let mut vuln_match_count = 0u32;

    if profile == ScanProfile::Full && config.collectors.vulnerability_matching {
        let software_ok = software_output
            .as_ref()
            .is_some_and(|output| output.status == CollectorStatus::Success);
        let software_disabled = !config.collectors.software_inventory;
        let load: FeedLoad = feed_manager.load(now);
        let advisory_count = load
            .feed
            .as_ref()
            .map(|feed| feed.advisories.len().min(u32::MAX as usize) as u32)
            .unwrap_or(0);
        let state = FeedState {
            source: load.source.clone(),
            status: load.status.clone(),
            last_attempt_at: Some(now),
            last_success_at: load.last_success_at,
            advisory_count,
            stale: load.stale,
            error: load.error.clone(),
            updated_at: now,
        };
        store.save_feed_state(&state)?;
        feed_state = Some(state);
        vuln_feed_status = load.status.clone();

        let mut errors = Vec::new();
        if let Some(error) = &load.error {
            errors.push(CollectorError::new("advisory_feed_incomplete", error));
        }
        if software_disabled {
            errors.push(CollectorError::new(
                "software_inventory_disabled",
                "vulnerability matching is enabled but software inventory is disabled; installed packages cannot be evaluated",
            ));
        } else if !software_ok {
            errors.push(CollectorError::new(
                "software_coverage_incomplete",
                "installed software collection did not fully succeed; vulnerability matching is incomplete",
            ));
        }

        let outcome = match (&load.feed, &software_output) {
            (Some(feed), Some(software)) if !software_disabled => {
                match_software(&software.data, feed)
            }
            _ => crate::vulnerability::MatchOutcome::default(),
        };
        vuln_ambiguous = outcome.ambiguous;
        vuln_match_count = outcome.matches.len().min(u32::MAX as usize) as u32;
        let trustworthy = load.trustworthy && software_ok && !software_disabled;
        vuln_trustworthy = trustworthy;
        let status = if errors.is_empty() && trustworthy {
            CollectorStatus::Success
        } else {
            CollectorStatus::Partial
        };
        let record = CollectorRecord {
            collector: "vulnerability_matching",
            status,
            item_count: vuln_match_count,
            errors,
        };
        persist_run(store, scan_id, &record, now)?;
        runs.push(record);
        vuln_matches = Some(outcome.matches);
    }

    // ------------------------------------------------------------------
    // Observations
    // ------------------------------------------------------------------
    if let Some(output) = &os_output {
        if output.status == CollectorStatus::Success {
            observe(
                store,
                scan_id,
                "os_info",
                json!({
                    "name": output.data.name,
                    "version": output.data.version,
                    "build": output.data.build,
                    "architecture": output.data.architecture,
                    "hostname": output.data.hostname,
                }),
                now,
            )?;
        }
    }
    if let Some(output) = &network_output {
        observe(
            store,
            scan_id,
            "network_interfaces",
            json!({
                "status": output.status.as_str(),
                "count": output.data.len(),
                "items": output.data.iter().take(MAX_OBSERVATION_ITEMS).collect::<Vec<_>>(),
            }),
            now,
        )?;
    }
    if let Some(output) = &process_output {
        observe(
            store,
            scan_id,
            "processes",
            json!({
                "status": output.status.as_str(),
                "count": output.data.len(),
                "items": output.data.iter().take(MAX_OBSERVATION_ITEMS).collect::<Vec<_>>(),
            }),
            now,
        )?;
    }
    if let Some(output) = &software_output {
        observe(
            store,
            scan_id,
            "software",
            json!({
                "status": output.status.as_str(),
                "count": output.data.len(),
                "items": output.data.iter().take(MAX_OBSERVATION_ITEMS).collect::<Vec<_>>(),
                "vulnerability_matches": vuln_match_count,
                "vulnerability_ambiguous": vuln_ambiguous,
                "feed_status": vuln_feed_status,
            }),
            now,
        )?;
    }
    if let Some(output) = &sockets_output {
        let listening: Vec<_> = output
            .data
            .iter()
            .filter(|socket| socket.is_listening)
            .collect();
        observe(
            store,
            scan_id,
            "sockets",
            json!({
                "status": output.status.as_str(),
                "count": output.data.len(),
                "listening_count": listening.len(),
                "items": output.data.iter().take(MAX_OBSERVATION_ITEMS).collect::<Vec<_>>(),
            }),
            now,
        )?;
    }
    if let Some(output) = &firewall_output {
        observe(
            store,
            scan_id,
            "firewall",
            json!({
                "status": output.status.as_str(),
                "profiles": output.data.profiles,
                "rules_complete": output.data.rules_complete,
                "rule_count": output.data.rules.len(),
            }),
            now,
        )?;
    }
    if let Some(output) = &auth_output {
        observe(
            store,
            scan_id,
            "authentication_events",
            json!({
                "status": output.status.as_str(),
                "count": output.data.len(),
                "items": output.data.iter().take(MAX_OBSERVATION_ITEMS).collect::<Vec<_>>(),
            }),
            now,
        )?;
    }
    if let Some(output) = &services_output {
        observe(
            store,
            scan_id,
            "services",
            json!({
                "status": output.status.as_str(),
                "items": output.data,
            }),
            now,
        )?;
    }
    if let Some(output) = &defender_output {
        observe(
            store,
            scan_id,
            "defender_status",
            json!({
                "status": output.status.as_str(),
                "antimalware_enabled": output.data.antimalware_enabled,
                "real_time_protection_enabled": output.data.real_time_protection_enabled,
                "signature_age_days": output.data.signature_age_days,
            }),
            now,
        )?;
    }

    // ------------------------------------------------------------------
    // Baselines
    // ------------------------------------------------------------------
    let socket_baseline_before = store.baseline_exists("socket")?;
    let mut socket_baseline_created = false;
    if let Some(output) = &sockets_output {
        if output.status == CollectorStatus::Success && !socket_baseline_before {
            let entries: Vec<(String, Value)> = output
                .data
                .iter()
                .filter(|socket| socket.is_listening)
                .map(|socket| {
                    (
                        socket.entity_key(),
                        json!({
                            "protocol": socket.protocol.as_str(),
                            "local_address": socket.local_address.to_string(),
                            "local_port": socket.local_port,
                            "process_name": socket.process_name,
                            "pid_informational": socket.pid,
                            "bind_scope": socket.bind_scope().as_str(),
                        }),
                    )
                })
                .collect();
            store.create_initial_baseline("socket", &entries, "initial_baseline", now)?;
            socket_baseline_created = true;
        }
    }
    let socket_baseline: HashMap<String, Value> = store.baseline_value_map("socket")?;

    let firewall_baseline_before = store.baseline_exists("firewall_rule")?;
    let mut firewall_baseline_created = false;
    if let Some(output) = &firewall_output {
        if output.status == CollectorStatus::Success
            && output.data.rules_complete
            && !firewall_baseline_before
        {
            let entries: Vec<(String, Value)> = output
                .data
                .rules
                .iter()
                .filter(|rule| is_permissive_inbound(rule))
                .map(|rule| {
                    (
                        format!("firewall_rule|{}", rule.name),
                        json!({
                            "display_name": rule.display_name,
                            "profiles": rule.profiles.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
                            "local_ports": rule.local_ports,
                            "protocol": rule.protocol,
                            "program": rule.program,
                        }),
                    )
                })
                .collect();
            store.create_initial_baseline("firewall_rule", &entries, "initial_baseline", now)?;
            firewall_baseline_created = true;
        }
    }
    let firewall_baseline_rules: HashSet<String> = store
        .baseline_entries("firewall_rule")?
        .into_iter()
        .map(|entry| entry.entity_key)
        .collect();

    // ------------------------------------------------------------------
    // Deterministic detection
    // ------------------------------------------------------------------
    let detection = detect_all(&DetectionInput {
        now,
        sockets: sockets_output.as_ref(),
        baseline_sockets: &socket_baseline,
        sockets_baseline_exists: socket_baseline_before || socket_baseline_created,
        sockets_baseline_created: socket_baseline_created,
        firewall: firewall_output.as_ref(),
        baseline_firewall_rules: &firewall_baseline_rules,
        firewall_baseline_exists: firewall_baseline_before || firewall_baseline_created,
        firewall_baseline_created,
        services: services_output.as_ref(),
        auth_events: auth_output.as_ref(),
        vulnerability_matches: vuln_matches.as_deref(),
        vuln_feed_trustworthy: vuln_trustworthy,
        vuln_feed_status: &vuln_feed_status,
    });

    // ------------------------------------------------------------------
    // Coverage and scan completion
    // ------------------------------------------------------------------
    let coverage_total = runs.len() as u32;
    let coverage_success = runs
        .iter()
        .filter(|run| run.status == CollectorStatus::Success)
        .count() as u32;
    let status = if coverage_total > 0 && coverage_success == coverage_total {
        ScanRunStatus::Success
    } else if coverage_total == 0 {
        ScanRunStatus::Failed
    } else if coverage_success > 0
        || runs
            .iter()
            .any(|run| run.status == CollectorStatus::Partial)
    {
        ScanRunStatus::Partial
    } else {
        ScanRunStatus::Failed
    };

    let mut summary = if coverage_total == 0 {
        format!(
            "No collectors were enabled for profile `{}`; coverage is unknown and missing telemetry is not a clean result.",
            profile.as_str()
        )
    } else if status == ScanRunStatus::Success {
        format!(
            "All {coverage_total} enabled collectors succeeded; {} finding candidate(s) observed, {} new, {} resolved.",
            detection.drafts.len(),
            coverage_success,
            detection.drafts.len()
        )
    } else {
        let failed: Vec<String> = runs
            .iter()
            .filter(|run| run.status != CollectorStatus::Success)
            .map(|run| format!("{}({})", run.collector, run.status.as_str()))
            .collect();
        format!(
            "{coverage_success}/{coverage_total} enabled collectors fully successful; incomplete coverage: {}. Missing telemetry must not be treated as clean.",
            failed.join(", ")
        )
    };
    if summary.chars().count() > 1000 {
        summary = summary.chars().take(1000).collect();
    }

    let os_name_owned = os_output
        .as_ref()
        .filter(|output| output.status == CollectorStatus::Success)
        .map(|output| output.data.name.clone());
    let os_version_owned = os_output
        .as_ref()
        .filter(|output| output.status == CollectorStatus::Success)
        .map(|output| output.data.version.clone());

    store.finish_scan(
        scan_id,
        now,
        status,
        coverage_total,
        coverage_success,
        os_name_owned.as_deref(),
        os_version_owned.as_deref(),
        &summary,
    )?;

    let scan_snapshot: Option<ScanRun> = store.scan_by_id(scan_id)?;
    let runs_snapshot: Vec<CollectorRun> = store.collector_runs(scan_id)?;

    let coverage_complete = status == ScanRunStatus::Success
        && coverage_total > 0
        && coverage_success == coverage_total;
    let coverage_warning = if coverage_complete {
        String::new()
    } else {
        format!(
            "Incomplete telemetry coverage ({coverage_success}/{coverage_total} collectors fully successful); unresolved findings cannot be resolved from missing telemetry."
        )
    };

    let notifications_enabled = config.telegram.enabled;
    let feed_snapshot = feed_state.clone();
    let apply = store.apply_detections(
        ApplyRequest {
            scan_id,
            now,
            drafts: &detection.drafts,
            resolvable_rules: &detection.resolvable_rules,
            alert_min_severity: config.alerts.minimum_severity,
            notifications_enabled,
            deduplicate: config.alerts.deduplicate,
            coverage_complete,
            coverage_warning: &coverage_warning,
        },
        |event| {
            if !notifications_enabled {
                return None;
            }
            build_incident_outbox(
                config,
                platform,
                os_name_owned.as_deref(),
                os_version_owned.as_deref(),
                scan_snapshot.as_ref(),
                &runs_snapshot,
                feed_snapshot.clone(),
                event,
                now,
            )
        },
    )?;

    let final_runs = store.collector_runs(scan_id)?;

    Ok(ScanOutcome {
        scan_id,
        kind,
        profile: profile.as_str().to_owned(),
        status,
        coverage_total,
        coverage_success,
        collector_runs: final_runs,
        apply,
        feed_state,
        vulnerability_matches: vuln_match_count,
        vulnerability_ambiguous: vuln_ambiguous,
        socket_baseline_created,
        firewall_baseline_created,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_incident_outbox(
    config: &Config,
    platform: Platform,
    os_name: Option<&str>,
    os_version: Option<&str>,
    scan: Option<&ScanRun>,
    runs: &[CollectorRun],
    feed_state: Option<FeedState>,
    event: &crate::storage::LifecycleEvent<'_>,
    now: DateTime<Utc>,
) -> Option<crate::storage::OutboxContent> {
    if event.event_type == FindingEventType::Resolved {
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
    snapshot.feed_state = feed_state;
    let html = render_report(&snapshot);
    let filename = report_filename(ReportKind::Incident, now, &event.finding.incident_id);
    let os_text = match (os_name, os_version) {
        (Some(name), Some(version)) => format!("{name} {version}"),
        (Some(name), None) => name.to_owned(),
        _ => "OS information unavailable".to_owned(),
    };
    let message = build_alert_message(
        &config.general.device_name,
        platform.as_str(),
        &os_text,
        event.event_type.as_str(),
        event.finding,
        &filename,
    );
    Some(crate::storage::OutboxContent {
        kind: "incident".to_owned(),
        message_text: message,
        html_content: html,
        attachment_filename: filename,
    })
}

/// Build the set of rules with no eligible findings (helper for tests).
pub fn no_rules() -> BTreeSet<String> {
    BTreeSet::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AuthEvent, FirewallProfile, FirewallProfileKind, FirewallRule, FirewallRuleAction,
        FirewallRuleDirection, ServiceRunState, SocketProtocol, SocketState,
    };
    use crate::vulnerability::{FeedFetcher, FeedSettings};
    use chrono::TimeZone;
    use std::sync::Mutex;

    fn fixed_now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 2, 12, 0, 0).single().unwrap()
    }

    fn socket(address: &str, port: u16, process: &str) -> SocketEntry {
        SocketEntry {
            protocol: SocketProtocol::Tcp,
            local_address: address.parse().unwrap(),
            local_port: port,
            remote_address: None,
            remote_port: None,
            state: SocketState::Listen,
            pid: Some(4242),
            process_name: Some(process.to_owned()),
            is_listening: true,
        }
    }

    struct MockTelemetry {
        sockets: Mutex<CollectorOutput<Vec<SocketEntry>>>,
        software: Mutex<CollectorOutput<Vec<InstalledSoftware>>>,
        firewall: Mutex<CollectorOutput<FirewallSnapshot>>,
        auth: Mutex<CollectorOutput<Vec<AuthEvent>>>,
        services: Mutex<CollectorOutput<Vec<ServiceState>>>,
    }

    impl MockTelemetry {
        fn new() -> Self {
            Self {
                sockets: Mutex::new(CollectorOutput::success(vec![socket(
                    "127.0.0.1",
                    445,
                    "System",
                )])),
                software: Mutex::new(CollectorOutput::success(Vec::new())),
                firewall: Mutex::new(CollectorOutput::success(FirewallSnapshot {
                    profiles: vec![FirewallProfile {
                        profile: FirewallProfileKind::Public,
                        enabled: Some(true),
                    }],
                    rules: Vec::new(),
                    rules_complete: false,
                })),
                auth: Mutex::new(CollectorOutput::success(Vec::new())),
                services: Mutex::new(CollectorOutput::success(vec![ServiceState {
                    name: "MpsSvc".to_owned(),
                    display_name: Some("Windows Defender Firewall".to_owned()),
                    state: ServiceRunState::Running,
                    is_critical: true,
                }])),
            }
        }
    }

    impl TelemetrySource for MockTelemetry {
        fn platform(&self) -> Platform {
            Platform::Windows
        }
        fn collect_os_info(&self) -> CollectorOutput<OsInfo> {
            CollectorOutput::success(OsInfo {
                name: "Windows 11 Pro".to_owned(),
                version: "24H2".to_owned(),
                build: Some("26100.1".to_owned()),
                architecture: "x86_64".to_owned(),
                kernel: None,
                hostname: "test-host".to_owned(),
            })
        }
        fn collect_network_interfaces(&self) -> CollectorOutput<Vec<NetworkInterface>> {
            CollectorOutput::success(Vec::new())
        }
        fn collect_processes(&self) -> CollectorOutput<Vec<ProcessInfo>> {
            CollectorOutput::success(Vec::new())
        }
        fn collect_installed_software(&self) -> CollectorOutput<Vec<InstalledSoftware>> {
            self.software.lock().unwrap().clone()
        }
        fn collect_sockets(&self) -> CollectorOutput<Vec<SocketEntry>> {
            self.sockets.lock().unwrap().clone()
        }
        fn collect_auth_events(&self) -> CollectorOutput<Vec<AuthEvent>> {
            self.auth.lock().unwrap().clone()
        }
        fn collect_firewall(&self) -> CollectorOutput<FirewallSnapshot> {
            self.firewall.lock().unwrap().clone()
        }
        fn collect_services(&self) -> CollectorOutput<Vec<ServiceState>> {
            self.services.lock().unwrap().clone()
        }
        fn collect_defender(&self) -> CollectorOutput<DefenderStatus> {
            CollectorOutput::success(DefenderStatus {
                antimalware_enabled: Some(true),
                real_time_protection_enabled: Some(true),
                signature_age_days: None,
            })
        }
    }

    struct StaticFetcher(Result<Vec<u8>, String>);
    impl FeedFetcher for StaticFetcher {
        fn fetch(&self, _url: &str) -> Result<Vec<u8>, String> {
            self.0.clone()
        }
    }

    fn offline_feed_manager(dir: &std::path::Path) -> FeedManager {
        FeedManager::with_parts(
            dir.join("feed-cache.json"),
            FeedSettings {
                path: None,
                url: Some("https://feed.invalid/example.json".to_owned()),
            },
            Box::new(StaticFetcher(Err("feed connection failed".to_owned()))),
            24,
        )
    }

    fn config_without_telegram() -> Config {
        let mut config = Config::default();
        config.telegram.enabled = false;
        // Keep tests focused on scan behavior; vulnerability matching is
        // disabled unless a test enables it with a feed fixture.
        config.collectors.vulnerability_matching = false;
        config
    }

    #[test]
    fn first_scan_establishes_baseline_without_socket_findings() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open_in_memory().unwrap();
        let config = config_without_telegram();
        let source: Arc<dyn TelemetrySource> = Arc::new(MockTelemetry::new());
        let feed = offline_feed_manager(dir.path());
        let now = fixed_now();
        let outcome = run_scan(
            &mut store,
            &config,
            &source,
            &feed,
            ScanKind::Manual,
            ScanProfile::Full,
            now,
        )
        .unwrap();
        assert!(outcome.socket_baseline_created);
        assert_eq!(outcome.apply.new, 0);
        assert!(store.baseline_exists("socket").unwrap());
        // Baseline has the loopback listener but no NET/PROC findings.
        assert_eq!(
            store
                .findings_filtered(&Default::default())
                .unwrap()
                .0
                .len(),
            0
        );
        // Feed disabled for this config; coverage should be complete.
        assert_eq!(outcome.status, ScanRunStatus::Success);
        assert_eq!(outcome.coverage_success, outcome.coverage_total);
    }

    struct SharedMock(Arc<MockTelemetry>);
    impl TelemetrySource for SharedMock {
        fn platform(&self) -> Platform {
            self.0.platform()
        }
        fn collect_os_info(&self) -> CollectorOutput<OsInfo> {
            self.0.collect_os_info()
        }
        fn collect_network_interfaces(&self) -> CollectorOutput<Vec<NetworkInterface>> {
            self.0.collect_network_interfaces()
        }
        fn collect_processes(&self) -> CollectorOutput<Vec<ProcessInfo>> {
            self.0.collect_processes()
        }
        fn collect_installed_software(&self) -> CollectorOutput<Vec<InstalledSoftware>> {
            self.0.collect_installed_software()
        }
        fn collect_sockets(&self) -> CollectorOutput<Vec<SocketEntry>> {
            self.0.collect_sockets()
        }
        fn collect_auth_events(&self) -> CollectorOutput<Vec<AuthEvent>> {
            self.0.collect_auth_events()
        }
        fn collect_firewall(&self) -> CollectorOutput<FirewallSnapshot> {
            self.0.collect_firewall()
        }
        fn collect_services(&self) -> CollectorOutput<Vec<ServiceState>> {
            self.0.collect_services()
        }
        fn collect_defender(&self) -> CollectorOutput<DefenderStatus> {
            self.0.collect_defender()
        }
    }

    #[test]
    fn listener_lifecycle_detects_then_resolves_then_failed_collector_preserves() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open_in_memory().unwrap();
        let config = config_without_telegram();
        let mock = Arc::new(MockTelemetry::new());
        let source: Arc<dyn TelemetrySource> = Arc::new(SharedMock(Arc::clone(&mock)));
        let feed = offline_feed_manager(dir.path());
        let now = fixed_now();
        run_scan(
            &mut store,
            &config,
            &source,
            &feed,
            ScanKind::Manual,
            ScanProfile::Full,
            now,
        )
        .unwrap();

        // Add an exposed listener.
        *mock.sockets.lock().unwrap() = CollectorOutput::success(vec![
            socket("127.0.0.1", 445, "System"),
            socket("0.0.0.0", 8080, "node.exe"),
        ]);
        let outcome = run_scan(
            &mut store,
            &config,
            &source,
            &feed,
            ScanKind::Manual,
            ScanProfile::Full,
            now + chrono::Duration::minutes(1),
        )
        .unwrap();
        assert!(outcome.apply.new >= 2);
        let (findings, _) = store.findings_filtered(&Default::default()).unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "NET-002" && f.status.as_str() == "new")
        );
        assert!(findings.iter().any(|f| f.rule_id == "NET-001"));
        assert!(findings.iter().any(|f| f.rule_id == "PROC-001"));

        // Failed collection must not resolve existing findings.
        *mock.sockets.lock().unwrap() =
            CollectorOutput::failed("socket_table_unavailable", "GetExtendedTcpTable failed");
        let outcome = run_scan(
            &mut store,
            &config,
            &source,
            &feed,
            ScanKind::Manual,
            ScanProfile::Full,
            now + chrono::Duration::minutes(2),
        )
        .unwrap();
        assert_eq!(outcome.apply.resolved, 0);
        let (findings, _) = store.findings_filtered(&Default::default()).unwrap();
        assert!(
            findings
                .iter()
                .filter(|f| f.rule_id == "NET-002")
                .all(|f| f.status.as_str() != "resolved")
        );

        // Successful collection without the listener resolves it.
        *mock.sockets.lock().unwrap() =
            CollectorOutput::success(vec![socket("127.0.0.1", 445, "System")]);
        let outcome = run_scan(
            &mut store,
            &config,
            &source,
            &feed,
            ScanKind::Manual,
            ScanProfile::Full,
            now + chrono::Duration::minutes(3),
        )
        .unwrap();
        assert!(outcome.apply.resolved >= 2);
        let (findings, _) = store.findings_filtered(&Default::default()).unwrap();
        assert!(
            findings
                .iter()
                .all(|f| f.rule_id != "NET-002" || f.status.as_str() == "resolved")
        );
    }

    #[test]
    fn unchanged_findings_do_not_repeat_or_duplicate() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open_in_memory().unwrap();
        let config = config_without_telegram();
        let mock = Arc::new(MockTelemetry::new());
        let source: Arc<dyn TelemetrySource> = Arc::new(SharedMock(Arc::clone(&mock)));
        let feed = offline_feed_manager(dir.path());
        let now = fixed_now();
        run_scan(
            &mut store,
            &config,
            &source,
            &feed,
            ScanKind::Manual,
            ScanProfile::Full,
            now,
        )
        .unwrap();
        *mock.sockets.lock().unwrap() = CollectorOutput::success(vec![
            socket("127.0.0.1", 445, "System"),
            socket("127.0.0.1", 9000, "node.exe"),
        ]);
        let first = run_scan(
            &mut store,
            &config,
            &source,
            &feed,
            ScanKind::Manual,
            ScanProfile::Full,
            now + chrono::Duration::minutes(1),
        )
        .unwrap();
        let count_first = store.findings_filtered(&Default::default()).unwrap().1;
        let second = run_scan(
            &mut store,
            &config,
            &source,
            &feed,
            ScanKind::Manual,
            ScanProfile::Full,
            now + chrono::Duration::minutes(2),
        )
        .unwrap();
        assert_eq!(
            store.findings_filtered(&Default::default()).unwrap().1,
            count_first
        );
        assert_eq!(second.apply.new, 0);
        assert!(second.apply.unchanged > 0);
        assert!(first.apply.new > 0);
    }

    #[test]
    fn vulnerability_matching_with_fresh_feed_and_stale_feed_behavior() {
        let dir = tempfile::tempdir().unwrap();
        let feed_path = dir.path().join("feed.json");
        let feed_json = serde_json::json!({
            "source": "fixture",
            "advisories": [{
                "id": "CVE-2026-0001",
                "ecosystem": "windows",
                "package": "Example App",
                "affected": ">= 1.0.0, < 1.2.3",
                "fixed_version": "1.2.3",
                "severity": "critical",
                "actively_exploited": true,
                "summary": "Fixture advisory"
            }]
        });
        std::fs::write(&feed_path, serde_json::to_vec(&feed_json).unwrap()).unwrap();
        let manager = FeedManager::with_parts(
            dir.path().join("feed-cache.json"),
            FeedSettings {
                path: Some(feed_path),
                url: None,
            },
            Box::new(StaticFetcher(Err("unused".to_owned()))),
            24,
        );

        let mut store = Store::open_in_memory().unwrap();
        let mut config = config_without_telegram();
        config.collectors.vulnerability_matching = true;
        let mock = Arc::new(MockTelemetry::new());
        *mock.software.lock().unwrap() = CollectorOutput::success(vec![InstalledSoftware {
            name: "Example App".to_owned(),
            version: Some("1.2.2".to_owned()),
            publisher: None,
            architecture: Some("x64".to_owned()),
            source: crate::model::SoftwareSource::WindowsRegistry64,
        }]);
        let source: Arc<dyn TelemetrySource> = Arc::new(SharedMock(Arc::clone(&mock)));
        let now = fixed_now();
        let outcome = run_scan(
            &mut store,
            &config,
            &source,
            &manager,
            ScanKind::Manual,
            ScanProfile::Full,
            now,
        )
        .unwrap();
        assert_eq!(outcome.status, ScanRunStatus::Success);
        assert_eq!(outcome.vulnerability_matches, 1);
        let (findings, _) = store.findings_filtered(&Default::default()).unwrap();
        let vuln = findings
            .iter()
            .find(|f| f.rule_id == "VULN-001")
            .expect("VULN-001");
        assert_eq!(vuln.severity, crate::model::Severity::Critical);
        assert!(
            vuln.evidence
                .iter()
                .any(|e| e.label == "advisory_id" && e.value == "CVE-2026-0001")
        );
    }

    #[test]
    fn firewall_rules_baseline_and_disabled_profile_detection() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open_in_memory().unwrap();
        let config = config_without_telegram();
        let mock = Arc::new(MockTelemetry::new());
        *mock.firewall.lock().unwrap() = CollectorOutput::success(FirewallSnapshot {
            profiles: vec![FirewallProfile {
                profile: FirewallProfileKind::Public,
                enabled: Some(false),
            }],
            rules: vec![FirewallRule {
                name: "Allow-Existing".to_owned(),
                display_name: Some("Allow Existing".to_owned()),
                direction: FirewallRuleDirection::Inbound,
                action: FirewallRuleAction::Allow,
                enabled: true,
                profiles: vec![FirewallProfileKind::Public],
                local_ports: Some("443".to_owned()),
                protocol: Some("TCP".to_owned()),
                program: None,
            }],
            rules_complete: true,
        });
        let source: Arc<dyn TelemetrySource> = Arc::new(SharedMock(Arc::clone(&mock)));
        let feed = offline_feed_manager(dir.path());
        let now = fixed_now();
        let outcome = run_scan(
            &mut store,
            &config,
            &source,
            &feed,
            ScanKind::Manual,
            ScanProfile::Full,
            now,
        )
        .unwrap();
        assert!(outcome.firewall_baseline_created);
        let (findings, _) = store.findings_filtered(&Default::default()).unwrap();
        // FW-001 fires for the disabled profile, but baseline rules do not
        // produce FW-002 on the first scan.
        assert!(findings.iter().any(|f| f.rule_id == "FW-001"));
        assert!(!findings.iter().any(|f| f.rule_id == "FW-002"));

        *mock.firewall.lock().unwrap() = CollectorOutput::success(FirewallSnapshot {
            profiles: vec![FirewallProfile {
                profile: FirewallProfileKind::Public,
                enabled: Some(true),
            }],
            rules: vec![
                FirewallRule {
                    name: "Allow-Existing".to_owned(),
                    display_name: None,
                    direction: FirewallRuleDirection::Inbound,
                    action: FirewallRuleAction::Allow,
                    enabled: true,
                    profiles: vec![FirewallProfileKind::Public],
                    local_ports: Some("443".to_owned()),
                    protocol: Some("TCP".to_owned()),
                    program: None,
                },
                FirewallRule {
                    name: "Allow-New".to_owned(),
                    display_name: None,
                    direction: FirewallRuleDirection::Inbound,
                    action: FirewallRuleAction::Allow,
                    enabled: true,
                    profiles: vec![FirewallProfileKind::Public],
                    local_ports: Some("3389".to_owned()),
                    protocol: Some("TCP".to_owned()),
                    program: None,
                },
            ],
            rules_complete: true,
        });
        run_scan(
            &mut store,
            &config,
            &source,
            &feed,
            ScanKind::Manual,
            ScanProfile::Full,
            now + chrono::Duration::minutes(1),
        )
        .unwrap();
        let (findings, _) = store.findings_filtered(&Default::default()).unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "FW-002" && f.entity_key == "firewall_rule|Allow-New")
        );
        // FW-001 resolved because firewall profile collection succeeded and no disabled profile remains.
        assert!(
            findings
                .iter()
                .all(|f| f.rule_id != "FW-001" || f.status.as_str() == "resolved")
        );
    }

    #[test]
    fn telegram_enabled_queues_incident_outbox_with_html_attachment() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open_in_memory().unwrap();
        let mut config = config_without_telegram();
        config.telegram.enabled = true;
        let mock = Arc::new(MockTelemetry::new());
        let source: Arc<dyn TelemetrySource> = Arc::new(SharedMock(Arc::clone(&mock)));
        let feed = offline_feed_manager(dir.path());
        let now = fixed_now();
        run_scan(
            &mut store,
            &config,
            &source,
            &feed,
            ScanKind::Manual,
            ScanProfile::Full,
            now,
        )
        .unwrap();
        *mock.sockets.lock().unwrap() = CollectorOutput::success(vec![
            socket("127.0.0.1", 445, "System"),
            socket("0.0.0.0", 8080, "node.exe"),
        ]);
        run_scan(
            &mut store,
            &config,
            &source,
            &feed,
            ScanKind::Manual,
            ScanProfile::Full,
            now + chrono::Duration::minutes(1),
        )
        .unwrap();
        let jobs = store.outbox_jobs(20).unwrap();
        assert!(!jobs.is_empty());
        for job in &jobs {
            assert_eq!(job.status, "pending");
            assert!(job.html_content.starts_with("<!DOCTYPE html>"));
            assert!(job.html_content.contains("Content-Security-Policy"));
            assert!(!job.message_text.contains("http://"));
            assert!(!job.message_text.contains("127.0.0.1:8787"));
            assert!(!job.html_content.contains("127.0.0.1:8787"));
            assert!(job.attachment_filename.ends_with(".html"));
        }
    }
}
