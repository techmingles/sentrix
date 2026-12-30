//! Command-line interface and dispatch.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use chrono::{Duration as ChronoDuration, Utc};
use clap::{Parser, Subcommand};

use crate::app;
use crate::baseline;
use crate::config::{Config, ConfigSource, DEFAULT_CONFIG_PATH, ENV_CONFIG_PATH};
use crate::doctor;
use crate::engine::{ScanOutcome, ScanProfile, SystemTelemetry, TelemetrySource, run_scan};
use crate::error::SentinelError;
use crate::logging;
use crate::model::{
    CollectorError, CollectorStatus, HostInventory, Platform, ScanKind, ScanRunStatus,
};
use crate::reports::{
    ReportKind, database_snapshot, hourly_snapshot, incident_snapshot, render_report,
    report_filename,
};
use crate::security::TelegramSecrets;
use crate::storage::{StorageError, Store};
use crate::vulnerability::FeedManager;

/// Maximum number of process/software rows printed in the human summary.
/// `inventory --json` always emits the complete collected data.
const SUMMARY_LIST_LIMIT: usize = 20;

/// Sentinel: local-first, read-only endpoint security monitor.
#[derive(Debug, Parser)]
#[command(
    name = "sentinel",
    version,
    about = "Local-first, read-only endpoint security monitor",
    long_about = None
)]
pub struct Cli {
    /// Path to a TOML configuration file (overrides SENTINEL_CONFIG and default discovery)
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Subcommand to run
    #[command(subcommand)]
    pub command: Command,
}

/// Available CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the foreground agent runtime until interrupted (Ctrl+C / SIGTERM)
    Run,
    /// Run one full scan and exit
    Scan,
    /// Generate a standalone HTML report from stored data
    Report {
        /// Report kind: full, manual, hourly, or incident
        #[arg(long, default_value = "full")]
        kind: String,
        /// Finding ID (required for `--kind incident`)
        #[arg(long, value_name = "ID")]
        finding_id: Option<i64>,
        /// Output HTML path (defaults to `<database directory>/reports/`)
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
    },
    /// Collect and print a read-only host inventory snapshot
    Inventory {
        /// Print the full inventory as JSON
        #[arg(long)]
        json: bool,
    },
    /// Manage approved baselines and finding suppression rules
    Baseline {
        /// Baseline or suppression operation
        #[command(subcommand)]
        command: BaselineCommand,
    },
    /// Apply retention cleanup to the SQLite database
    Cleanup {
        /// Report what would be deleted without changing the database
        #[arg(long)]
        dry_run: bool,
    },
    /// Validate configuration, paths, and permissions without exposing secrets
    Doctor,
    /// Print version and build metadata
    Version,
}

/// Baseline and suppression subcommands.
#[derive(Debug, Subcommand)]
pub enum BaselineCommand {
    /// Create an initial baseline from current host observations
    Create {
        /// Baseline kind: socket, firewall_rule, or all
        #[arg(long, default_value = "all")]
        kind: String,
    },
    /// Explicitly approve one baseline entry (recorded in the audit log)
    Approve {
        /// Baseline kind (for example `socket` or `firewall_rule`)
        #[arg(long)]
        kind: String,
        /// Entity key (for example `tcp|0.0.0.0:8080` or `firewall_rule|Allow-Web`)
        #[arg(long)]
        key: String,
        /// Reason for approval (required, audited)
        #[arg(long)]
        reason: String,
        /// Optional JSON object with metadata; auto-derived from the key when omitted
        #[arg(long)]
        value_json: Option<String>,
    },
    /// Suppress findings matching a rule and entity key (`*` matches all)
    Suppress {
        /// Rule ID (for example `NET-002`) or `*` for all rules
        #[arg(long)]
        rule: String,
        /// Entity key or `*` for all entities
        #[arg(long)]
        entity: String,
        /// Reason for suppression (required, audited)
        #[arg(long)]
        reason: String,
        /// Optional expiry: RFC 3339 timestamp or relative duration such as `24h` or `7d`
        #[arg(long)]
        expires: Option<String>,
    },
    /// List baseline entries and suppression rules
    List {
        /// Limit baseline output to one kind (socket, firewall_rule, or all)
        #[arg(long)]
        kind: Option<String>,
        /// Include expired suppression rules
        #[arg(long)]
        include_expired: bool,
    },
    /// Remove a suppression rule
    Unsuppress {
        /// Rule ID (or `*`)
        #[arg(long)]
        rule: String,
        /// Entity key (or `*`)
        #[arg(long)]
        entity: String,
    },
}

/// Execute a parsed CLI invocation.
///
/// `doctor` returns exit code 1 when it finds a blocking issue. `scan` returns
/// exit code 2 when the scan result is `failed` (no usable coverage). `report`
/// returns a non-zero exit when it cannot be generated.
pub fn execute(cli: Cli) -> Result<ExitCode, SentinelError> {
    match cli.command {
        Command::Version => {
            println!("{}", build_info());
            Ok(ExitCode::SUCCESS)
        }
        Command::Doctor => run_doctor(cli.config.as_deref()),
        Command::Inventory { json } => run_inventory(cli.config.as_deref(), json),
        Command::Run => {
            let (config, _source) = load_config(cli.config.as_deref())?;
            logging::init_from_env()?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            runtime.block_on(app::run(config))?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Scan => run_scan_command(cli.config.as_deref()),
        Command::Report {
            kind,
            finding_id,
            output,
        } => run_report_command(cli.config.as_deref(), &kind, finding_id, output.as_deref()),
        Command::Baseline { command } => run_baseline_command(cli.config.as_deref(), command),
        Command::Cleanup { dry_run } => run_cleanup_command(cli.config.as_deref(), dry_run),
    }
}

fn run_scan_command(explicit: Option<&Path>) -> Result<ExitCode, SentinelError> {
    let (config, _source) = load_config(explicit)?;
    logging::init_from_env()?;
    let now = Utc::now();
    let mut store = Store::open(&config.general.database_path)?;
    let cache_path = store.data_dir().join("advisory-feed-cache.json");
    let feed = FeedManager::new(cache_path);
    let source: Arc<dyn TelemetrySource> = Arc::new(SystemTelemetry::new());
    let outcome = run_scan(
        &mut store,
        &config,
        &source,
        &feed,
        ScanKind::Manual,
        ScanProfile::Full,
        now,
    )?;
    if store.health()?.is_none() {
        store.start_health(now, "running", Some("manual CLI scan"))?;
    }
    if store.health()?.is_some_and(|health| health.last_full_scan_at.is_none()) {
        store.record_full_scan_finished(now, outcome.status.as_str())?;
    }
    print!("{}", render_scan_outcome(&outcome));
    Ok(match outcome.status {
        ScanRunStatus::Failed => ExitCode::from(2),
        ScanRunStatus::Success | ScanRunStatus::Partial => ExitCode::SUCCESS,
    })
}

/// Render a human-readable summary of a completed scan, including coverage and errors.
pub fn render_scan_outcome(outcome: &ScanOutcome) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Sentinel scan #{}", outcome.scan_id);
    let _ = writeln!(
        out,
        "Kind: {} | Profile: {} | Status: {}",
        outcome.kind.as_str(),
        outcome.profile,
        outcome.status.as_str()
    );
    let _ = writeln!(
        out,
        "Coverage: {}/{} enabled collectors fully successful",
        outcome.coverage_success, outcome.coverage_total
    );
    let _ = writeln!(out, "Collectors:");
    for run in &outcome.collector_runs {
        let _ = writeln!(
            out,
            "  - {}: {} ({} item(s))",
            run.collector,
            run.status.as_str(),
            run.item_count
        );
        for error in &run.errors {
            let _ = writeln!(out, "      error [{}]: {}", error.code, error.summary);
        }
    }
    match &outcome.feed_state {
        Some(feed) => {
            let _ = writeln!(
                out,
                "Vulnerability feed: {} (source: {}, advisories: {}, stale: {})",
                feed.status, feed.source, feed.advisory_count, feed.stale
            );
            if let Some(error) = &feed.error {
                let _ = writeln!(out, "  feed error: {error}");
            }
        }
        None => {
            let _ = writeln!(out, "Vulnerability feed: not evaluated");
        }
    }
    let apply = &outcome.apply;
    let _ = writeln!(
        out,
        "Findings: candidates={} new={} changed={} severity_increased={} reopened={} resolved={} suppressed={} unchanged={} alerts_queued={}",
        apply.observed,
        apply.new,
        apply.changed,
        apply.severity_increased,
        apply.reopened,
        apply.resolved,
        apply.suppressed,
        apply.unchanged,
        apply.alerts_queued
    );
    let _ = writeln!(
        out,
        "Baselines: socket_created={} firewall_baseline_created={}",
        outcome.socket_baseline_created, outcome.firewall_baseline_created
    );
    if outcome.status != ScanRunStatus::Success {
        let _ = writeln!(
            out,
            "Warning: telemetry coverage is incomplete ({}); absence of findings is not proof of a clean host.",
            outcome.status.as_str()
        );
    }
    let _ = writeln!(
        out,
        "Note: Sentinel is read-only; findings require interpretation and no automatic remediation is performed."
    );
    out
}

fn parse_report_kind(raw: &str) -> Result<ReportKind, SentinelError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "full" => Ok(ReportKind::Full),
        "hourly" => Ok(ReportKind::Hourly),
        "manual" => Ok(ReportKind::Manual),
        "incident" => Ok(ReportKind::Incident),
        other => Err(SentinelError::Report(format!(
            "unknown report kind `{other}`; expected full, manual, hourly, or incident"
        ))),
    }
}

fn run_report_command(
    explicit: Option<&Path>,
    kind_raw: &str,
    finding_id: Option<i64>,
    output: Option<&Path>,
) -> Result<ExitCode, SentinelError> {
    let (config, _source) = load_config(explicit)?;
    let kind = parse_report_kind(kind_raw)?;
    let now = Utc::now();
    let store = Store::open(&config.general.database_path)?;
    let snapshot = match kind {
        ReportKind::Incident => {
            let id = finding_id.ok_or_else(|| {
                SentinelError::Report(
                    "`--kind incident` requires `--finding-id <ID>`".to_owned(),
                )
            })?;
            let finding = store.finding_by_id(id)?.ok_or_else(|| {
                StorageError::NotFound(format!("finding {id} was not found"))
            })?;
            let related = store.findings_for_incident(&finding.incident_id)?;
            let scan = store.latest_scan()?;
            let runs = match &scan {
                Some(scan) => store.collector_runs(scan.id)?,
                None => Vec::new(),
            };
            let platform = scan
                .as_ref()
                .map(|scan| scan.platform)
                .unwrap_or_else(Platform::detect);
            let os_name = scan.as_ref().and_then(|scan| scan.os_name.clone());
            let os_version = scan.as_ref().and_then(|scan| scan.os_version.clone());
            let mut snapshot = incident_snapshot(
                &config,
                platform,
                os_name.as_deref(),
                os_version.as_deref(),
                scan.as_ref(),
                &runs,
                &finding,
                &related,
                now,
            );
            snapshot.feed_state = store.feed_state()?;
            snapshot.health = store.health()?;
            snapshot
        }
        ReportKind::Hourly => {
            hourly_snapshot(&store, &config, now, now - ChronoDuration::hours(1))?
        }
        ReportKind::Full | ReportKind::Manual => database_snapshot(&store, &config, kind, now)?,
    };
    let warnings = snapshot.warnings();
    let html = render_report(&snapshot);
    let filename = report_filename(kind, now, &snapshot.report_id);
    let default_path = store.data_dir().join("reports").join(&filename);
    let path = output.map(Path::to_path_buf).unwrap_or(default_path);
    if path.exists() {
        return Err(SentinelError::Report(format!(
            "refusing to overwrite existing report at {}",
            path.display()
        )));
    }
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, html.as_bytes())?;
    println!("Sentinel {} report generated", kind.as_str());
    println!("Report ID: {}", snapshot.report_id);
    println!("Path: {}", path.display());
    println!("Bytes: {}", html.len());
    println!("Warnings: {}", warnings.len());
    for warning in &warnings {
        println!("  - {warning}");
    }
    println!(
        "Note: the report is self-contained and contains no dashboard links or secrets."
    );
    Ok(ExitCode::SUCCESS)
}

fn run_baseline_command(
    explicit: Option<&Path>,
    command: BaselineCommand,
) -> Result<ExitCode, SentinelError> {
    let (config, _source) = load_config(explicit)?;
    let now = Utc::now();
    let mut store = Store::open(&config.general.database_path)?;
    match command {
        BaselineCommand::Create { kind } => {
            let kinds = baseline::normalize_kind(&kind).map_err(SentinelError::from)?;
            let mut failed = false;
            for baseline_kind in kinds {
                match baseline::create_initial_baseline(&mut store, baseline_kind, now) {
                    Ok(report) => {
                        println!(
                            "Baseline `{}`: observed {} entity(ies), inserted {}, already existed: {}",
                            report.kind, report.observed, report.inserted, report.already_existed
                        );
                    }
                    Err(err) => {
                        eprintln!("Could not create baseline `{baseline_kind}`: {err}");
                        failed = true;
                    }
                }
            }
            Ok(if failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        BaselineCommand::Approve {
            kind,
            key,
            reason,
            value_json,
        } => {
            baseline::approve(
                &mut store,
                &kind,
                &key,
                value_json.as_deref(),
                &reason,
                now,
            )?;
            println!("Approved baseline entry: kind={kind} key={key}");
            println!("Reason: {}", reason.trim());
            println!("Audit event recorded.");
            Ok(ExitCode::SUCCESS)
        }
        BaselineCommand::Suppress {
            rule,
            entity,
            reason,
            expires,
        } => {
            let affected = baseline::suppress(
                &mut store,
                &rule,
                &entity,
                &reason,
                expires.as_deref(),
                now,
            )?;
            println!(
                "Suppression saved: rule={rule} entity={entity} active_findings_suppressed={affected}"
            );
            println!("Reason: {}", reason.trim());
            println!(
                "Expires: {}",
                expires.as_deref().unwrap_or("never (manual removal required)")
            );
            Ok(ExitCode::SUCCESS)
        }
        BaselineCommand::List {
            kind,
            include_expired,
        } => {
            print_baseline_list(&store, kind.as_deref(), include_expired, now)?;
            Ok(ExitCode::SUCCESS)
        }
        BaselineCommand::Unsuppress { rule, entity } => {
            let removed = baseline::unsuppress(&mut store, &rule, &entity, now)?;
            println!(
                "Suppression rule={rule} entity={entity}: {}",
                if removed {
                    "removed (audit event recorded)"
                } else {
                    "not found"
                }
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print_baseline_list(
    store: &Store,
    kind: Option<&str>,
    include_expired: bool,
    now: chrono::DateTime<Utc>,
) -> Result<(), SentinelError> {
    let kinds: Vec<&'static str> = match kind {
        Some(raw) => baseline::normalize_kind(raw).map_err(SentinelError::from)?,
        None => vec![baseline::SOCKET_KIND, baseline::FIREWALL_RULE_KIND],
    };
    println!("Approved baselines:");
    for kind in kinds {
        let summary = store.baseline_summary(kind)?;
        println!(
            "  {}: {} entries (initial {}, user-approved {})",
            summary.kind,
            summary.entries,
            summary.initial_entries,
            summary.user_approved_entries
        );
        for entry in store.baseline_entries(kind)? {
            let reason = entry.reason.as_deref().unwrap_or("none");
            println!(
                "    - {} [source={} reason={}] meta={}",
                entry.entity_key, entry.source, reason, entry.value
            );
        }
    }
    let suppressions = store.suppressions(include_expired, now)?;
    println!(
        "Suppressions ({}):",
        if include_expired {
            "including expired"
        } else {
            "active only"
        }
    );
    if suppressions.is_empty() {
        println!("  none");
    }
    for entry in suppressions {
        println!(
            "  - rule={} entity={} reason=\"{}\" created={} expires={}",
            entry.rule_id,
            entry.entity_key,
            entry.reason,
            entry.created_at.to_rfc3339(),
            entry
                .expires_at
                .map(|value| value.to_rfc3339())
                .unwrap_or_else(|| "never".to_owned())
        );
    }
    Ok(())
}

fn run_cleanup_command(explicit: Option<&Path>, dry_run: bool) -> Result<ExitCode, SentinelError> {
    let (config, _source) = load_config(explicit)?;
    let now = Utc::now();
    let mut store = Store::open(&config.general.database_path)?;
    let report = store.cleanup(config.general.data_retention_days, now, dry_run)?;
    println!(
        "Retention cleanup ({}) - retention {} day(s)",
        if dry_run { "dry run; no changes applied" } else { "applied" },
        config.general.data_retention_days
    );
    println!("  observations: {}", report.observations_deleted);
    println!("  scan runs: {}", report.scans_deleted);
    println!("  resolved findings: {}", report.resolved_findings_deleted);
    println!("  delivered notifications: {}", report.delivered_outbox_deleted);
    println!("  audit entries: {}", report.audit_deleted);
    Ok(ExitCode::SUCCESS)
}

fn load_config(explicit: Option<&Path>) -> Result<(Config, ConfigSource), SentinelError> {
    let env_value = std::env::var(ENV_CONFIG_PATH).ok();
    let (config, source) = Config::resolve(
        explicit,
        env_value.as_deref(),
        Path::new(DEFAULT_CONFIG_PATH),
    )?;
    Ok((config, source))
}

fn run_doctor(explicit: Option<&Path>) -> Result<ExitCode, SentinelError> {
    let (config, source) = load_config(explicit)?;
    let secrets = TelegramSecrets::from_env();
    let report = doctor::diagnose(&config, &source, &secrets, Platform::detect());
    print!("{}", report.render());
    Ok(if report.passed() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn run_inventory(explicit: Option<&Path>, json: bool) -> Result<ExitCode, SentinelError> {
    let _ = load_config(explicit)?;
    logging::init_from_env()?;
    let provider = crate::platform::host_inventory_provider();
    let inventory = provider.collect_host_inventory();
    if json {
        println!("{}", serde_json::to_string_pretty(&inventory)?);
    } else {
        print!("{}", render_inventory(&inventory));
    }
    Ok(ExitCode::SUCCESS)
}

/// Render the human-readable inventory summary.
///
/// Per-collector coverage status and errors are always shown; process and
/// software lists are capped at [`SUMMARY_LIST_LIMIT`] rows, with `--json`
/// available for the complete data.
pub fn render_inventory(inventory: &HostInventory) -> String {
    let mut out = String::new();
    let statuses = [
        inventory.os.status,
        inventory.network_interfaces.status,
        inventory.processes.status,
        inventory.software.status,
    ];
    let successful = statuses
        .iter()
        .filter(|status| **status == CollectorStatus::Success)
        .count();

    let _ = writeln!(out, "Sentinel host inventory");
    let _ = writeln!(out, "Collected at: {}", inventory.collected_at.to_rfc3339());
    let _ = writeln!(out, "Platform: {}", inventory.platform.as_str());
    let _ = writeln!(
        out,
        "Coverage: {} ({successful}/{} collectors fully successful)",
        if inventory.is_complete() {
            "complete"
        } else {
            "incomplete"
        },
        statuses.len()
    );

    let os = &inventory.os;
    let _ = writeln!(out);
    let _ = writeln!(out, "[OS] {}", os.status.as_str());
    let _ = writeln!(out, "  name: {}", os.data.name);
    let _ = writeln!(out, "  version: {}", os.data.version);
    let _ = writeln!(
        out,
        "  build: {}",
        os.data.build.as_deref().unwrap_or("unknown")
    );
    let _ = writeln!(out, "  architecture: {}", os.data.architecture);
    let _ = writeln!(
        out,
        "  kernel: {}",
        os.data.kernel.as_deref().unwrap_or("unknown")
    );
    let _ = writeln!(out, "  hostname: {}", os.data.hostname);
    append_errors(&mut out, &os.errors);

    let network = &inventory.network_interfaces;
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "[Network interfaces] {} ({} interface(s))",
        network.status.as_str(),
        network.data.len()
    );
    for interface in &network.data {
        let state = if interface.is_up { "up" } else { "down" };
        let loopback = if interface.is_loopback {
            ", loopback"
        } else {
            ""
        };
        let _ = writeln!(out, "  - {} [{state}{loopback}]", interface.name);
        if let Some(description) = &interface.description {
            let _ = writeln!(out, "    description: {description}");
        }
        if let Some(mac) = &interface.mac_address {
            let _ = writeln!(out, "    mac: {mac}");
        }
        if let Some(mtu) = interface.mtu {
            let _ = writeln!(out, "    mtu: {mtu}");
        }
        if interface.addresses.is_empty() {
            let _ = writeln!(out, "    addresses: none");
        } else {
            for entry in &interface.addresses {
                match entry.prefix_length {
                    Some(prefix) => {
                        let _ = writeln!(out, "    address: {}/{}", entry.address, prefix);
                    }
                    None => {
                        let _ = writeln!(out, "    address: {}", entry.address);
                    }
                }
            }
        }
    }
    append_errors(&mut out, &network.errors);

    let processes = &inventory.processes;
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "[Processes] {} ({} process(es))",
        processes.status.as_str(),
        processes.data.len()
    );
    for process in processes.data.iter().take(SUMMARY_LIST_LIMIT) {
        let parent = process
            .parent_pid
            .map(|pid| pid.to_string())
            .unwrap_or_else(|| "unknown".to_owned());
        let threads = process
            .thread_count
            .map(|count| count.to_string())
            .unwrap_or_else(|| "unknown".to_owned());
        let executable = process.executable.as_deref().unwrap_or("unavailable");
        let _ = writeln!(
            out,
            "  - pid={} ppid={} name={} threads={} exe={}",
            process.pid, parent, process.name, threads, executable
        );
    }
    if processes.data.len() > SUMMARY_LIST_LIMIT {
        let _ = writeln!(
            out,
            "  ... {} more; use `inventory --json` for the full list",
            processes.data.len() - SUMMARY_LIST_LIMIT
        );
    }
    append_errors(&mut out, &processes.errors);

    let software = &inventory.software;
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "[Installed software] {} ({} item(s))",
        software.status.as_str(),
        software.data.len()
    );
    for entry in software.data.iter().take(SUMMARY_LIST_LIMIT) {
        let version = entry.version.as_deref().unwrap_or("unknown");
        let _ = writeln!(
            out,
            "  - {} {} [{}]",
            entry.name,
            version,
            entry.source.as_str()
        );
    }
    if software.data.len() > SUMMARY_LIST_LIMIT {
        let _ = writeln!(
            out,
            "  ... {} more; use `inventory --json` for the full list",
            software.data.len() - SUMMARY_LIST_LIMIT
        );
    }
    append_errors(&mut out, &software.errors);

    out
}

fn append_errors(out: &mut String, errors: &[CollectorError]) {
    for error in errors {
        let _ = writeln!(out, "  error [{}]: {}", error.code, error.summary);
    }
}

/// Build metadata printed by `sentinel version`.
pub fn build_info() -> String {
    format!(
        "sentinel {}\ntarget: {} ({})\nprofile: {}",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::ARCH,
        std::env::consts::OS,
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        CollectorOutput, InstalledSoftware, InterfaceAddress, NetworkInterface, OsInfo,
        ProcessInfo, SoftwareSource,
    };
    use chrono::Utc;
    use std::net::{IpAddr, Ipv4Addr};

    fn sample_inventory() -> HostInventory {
        HostInventory {
            collected_at: Utc::now(),
            platform: Platform::Windows,
            os: CollectorOutput::success(OsInfo {
                name: "Windows 11 Pro".to_owned(),
                version: "24H2".to_owned(),
                build: Some("26100.1234".to_owned()),
                architecture: "x86_64".to_owned(),
                kernel: None,
                hostname: "test-host".to_owned(),
            }),
            network_interfaces: CollectorOutput::partial(
                vec![NetworkInterface {
                    name: "Ethernet".to_owned(),
                    description: Some("Example adapter".to_owned()),
                    mac_address: Some("00:1a:2b:3c:4d:5e".to_owned()),
                    addresses: vec![InterfaceAddress {
                        address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                        prefix_length: Some(24),
                    }],
                    is_up: true,
                    is_loopback: false,
                    mtu: Some(1500),
                }],
                vec![CollectorError::new(
                    "sysfs_unavailable",
                    "MAC addresses unavailable",
                )],
            ),
            processes: CollectorOutput::success(
                (1..=25)
                    .map(|pid| ProcessInfo {
                        pid,
                        parent_pid: Some(0),
                        name: format!("proc-{pid}"),
                        executable: None,
                        thread_count: Some(1),
                    })
                    .collect(),
            ),
            software: CollectorOutput::unsupported("not implemented"),
        }
    }

    #[test]
    fn render_inventory_shows_coverage_errors_and_truncation_notice() {
        let rendered = render_inventory(&sample_inventory());
        assert!(rendered.contains("Coverage: incomplete (2/4 collectors fully successful)"));
        assert!(rendered.contains("[OS] success"));
        assert!(rendered.contains("version: 24H2"));
        assert!(rendered.contains("kernel: unknown"));
        assert!(rendered.contains("[Network interfaces] partial (1 interface(s))"));
        assert!(rendered.contains("address: 192.0.2.10/24"));
        assert!(rendered.contains("error [sysfs_unavailable]: MAC addresses unavailable"));
        assert!(rendered.contains("[Processes] success (25 process(es))"));
        assert!(rendered.contains("... 5 more; use `inventory --json` for the full list"));
        assert!(rendered.contains("[Installed software] unsupported (0 item(s))"));
        assert!(rendered.contains("error [unsupported]: not implemented"));
    }

    #[test]
    fn render_inventory_lists_software_source_and_version() {
        let mut inventory = sample_inventory();
        inventory.software = CollectorOutput::success(vec![InstalledSoftware {
            name: "Example App".to_owned(),
            version: Some("1.2.3".to_owned()),
            publisher: None,
            architecture: None,
            source: SoftwareSource::Dpkg,
        }]);
        let rendered = render_inventory(&inventory);
        assert!(rendered.contains("- Example App 1.2.3 [dpkg]"));
    }
}
