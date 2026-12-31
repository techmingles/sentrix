//! Standalone, offline HTML reports.
//!
//! Reports contain inline CSS only, require no JavaScript, escape every
//! untrusted value, never include dashboard URLs or credentials, and are
//! bounded in size and item count. Timestamps are stored in UTC and rendered
//! in the configured timezone with the timezone stated explicitly.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Local, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::model::{FindingRecord, Platform, ScanRunStatus, Severity};
use crate::storage::{
    ChangeCounts, CollectorRun, FeedState, FindingEventRecord, FindingFilter, HealthRecord,
    ScanRun, SeverityCounts, StorageError, Store,
};

/// Maximum report size in bytes.
pub const MAX_REPORT_BYTES: usize = 512 * 1024;
/// Maximum findings rendered in one report.
pub const MAX_REPORT_FINDINGS: usize = 60;
/// Maximum evidence items rendered per finding.
pub const MAX_REPORT_EVIDENCE: usize = 16;
/// Maximum remediation steps rendered per finding.
pub const MAX_REPORT_REMEDIATION: usize = 8;
/// Maximum lifecycle events rendered in a report.
pub const MAX_REPORT_EVENTS: usize = 80;
/// Maximum collector error rows rendered.
pub const MAX_REPORT_ERRORS: usize = 50;

/// Strict CSP meta policy for standalone reports.
pub const REPORT_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'";

/// Report kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportKind {
    /// One finding and related evidence.
    Incident,
    /// Findings changed in an interval plus open high/critical findings.
    Hourly,
    /// Full scan report with coverage and findings.
    Full,
    /// Manual snapshot of current database state.
    Manual,
}

impl ReportKind {
    /// Lowercase wire/filename label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Incident => "incident",
            Self::Hourly => "hourly",
            Self::Full => "full",
            Self::Manual => "manual",
        }
    }

    /// Human-readable report title.
    pub const fn title(self) -> &'static str {
        match self {
            Self::Incident => "Incident Report",
            Self::Hourly => "Hourly Summary",
            Self::Full => "Full Scan Report",
            Self::Manual => "Manual Snapshot Report",
        }
    }
}

/// Self-contained report snapshot rendered to HTML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSnapshot {
    /// Report kind.
    pub kind: ReportKind,
    /// Stable report identifier.
    pub report_id: String,
    /// Device label.
    pub device_label: String,
    /// Target platform.
    pub platform: Platform,
    /// OS name when known.
    pub os_name: Option<String>,
    /// OS version when known.
    pub os_version: Option<String>,
    /// Generation timestamp in UTC.
    pub generated_at: DateTime<Utc>,
    /// Configured timezone label (`local` or `utc`) with offset detail.
    pub timezone: String,
    /// Latest scan, when one is recorded.
    pub scan: Option<ScanRun>,
    /// Collector runs for the latest scan.
    pub collector_runs: Vec<CollectorRun>,
    /// Severity histogram.
    pub severity_counts: SeverityCounts,
    /// Findings included in the report.
    pub findings: Vec<FindingRecord>,
    /// Lifecycle events included in the report.
    pub events: Vec<FindingEventRecord>,
    /// Change counts for an interval when applicable.
    pub changes: Option<ChangeCounts>,
    /// Advisory feed state when known.
    pub feed_state: Option<FeedState>,
    /// Agent health row when known.
    pub health: Option<HealthRecord>,
    /// Flattened collector errors/messages for additional warnings.
    pub extra_warnings: Vec<String>,
    /// Optional interval start for hourly reports (UTC).
    pub interval_start: Option<DateTime<Utc>>,
}

impl ReportSnapshot {
    /// Whether every collector in the latest scan was fully successful.
    pub fn coverage_complete(&self) -> bool {
        match &self.scan {
            Some(scan) => {
                scan.status == ScanRunStatus::Success
                    && scan.coverage_total > 0
                    && scan.coverage_success == scan.coverage_total
                    && self
                        .collector_runs
                        .iter()
                        .all(|run| run.status == crate::model::CollectorStatus::Success)
            }
            None => false,
        }
    }

    /// Coverage warnings derived from scan/collector/feed state.
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        match &self.scan {
            None => warnings.push(
                "No completed scan is recorded; telemetry coverage is unknown and missing telemetry must not be treated as clean."
                    .to_owned(),
            ),
            Some(scan) => {
                if scan.coverage_total == 0 {
                    warnings.push("The latest scan attempted no collectors; coverage is unknown.".to_owned());
                } else if scan.coverage_success < scan.coverage_total
                    || scan.status != ScanRunStatus::Success
                {
                    warnings.push(format!(
                        "Incomplete coverage: {}/{} enabled collectors fully successful (scan status: {}). A missing finding does not prove the condition is absent; absence of findings is not proof of a clean host.",
                        scan.coverage_success, scan.coverage_total, scan.status
                    ));
                }
                if scan.status == ScanRunStatus::Failed {
                    warnings.push("The latest scan failed or was interrupted before completion.".to_owned());
                }
            }
        }
        for run in &self.collector_runs {
            if run.status != crate::model::CollectorStatus::Success {
                let first_error = run
                    .errors
                    .first()
                    .map(|error| format!(" ({}: {})", error.code, error.summary))
                    .unwrap_or_default();
                warnings.push(format!(
                    "Collector `{}` reported status `{}`{first_error}.",
                    run.collector, run.status
                ));
            }
        }
        if let Some(feed) = &self.feed_state {
            if feed.stale || feed.status != "fresh" {
                warnings.push(format!(
                    "Vulnerability advisory feed status is `{}` (stale: {}). Vulnerability matching may be incomplete or based on cached data{}.",
                    feed.status,
                    feed.stale,
                    feed.error
                        .as_deref()
                        .map(|error| format!(": {error}"))
                        .unwrap_or_default()
                ));
            }
        }
        warnings.extend(self.extra_warnings.iter().cloned());
        warnings
    }
}

/// Stable sanitized filename for a report.
pub fn report_filename(kind: ReportKind, generated_at: DateTime<Utc>, report_id: &str) -> String {
    let stamp = generated_at.format("%Y%m%dT%H%M%SZ").to_string();
    let safe_id: String = report_id
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-' || *ch == '_')
        .take(40)
        .collect();
    let safe_id = if safe_id.is_empty() {
        "report".to_owned()
    } else {
        safe_id
    };
    format!("sentinel-{}-{stamp}-{safe_id}.html", kind.as_str())
}

/// Write generated HTML to `path` atomically.
///
/// The report is written to a temporary file in the destination directory,
/// flushed to disk, and only then published under the final name. Existing
/// files are never overwritten. On any failure the temporary file is removed,
/// so an interrupted report cannot leave a partial HTML file behind.
pub fn write_report_file(path: &Path, html: &str) -> io::Result<()> {
    if path.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "refusing to overwrite existing report at {}",
                path.display()
            ),
        ));
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    fs::create_dir_all(&parent)?;

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("report.html");
    let temp_path = parent.join(format!(".{file_name}.{}.{}.tmp", std::process::id(), nonce));

    let result = (|| -> io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;
        file.write_all(html.as_bytes())?;
        file.sync_all()?;
        drop(file);
        if path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "refusing to overwrite existing report at {}",
                    path.display()
                ),
            ));
        }
        fs::rename(&temp_path, path)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

/// Escape text for HTML element content and quoted attributes.
pub fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 16);
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Remove URL-like strings so untrusted values can never inject a dashboard or
/// remote link into reports or Telegram text.
pub fn redact_urls(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while !rest.is_empty() {
        let lower = rest.to_ascii_lowercase();
        let next = ["http://", "https://", "www."]
            .iter()
            .filter_map(|needle| lower.find(needle))
            .min();
        match next {
            Some(index) => {
                out.push_str(&rest[..index]);
                out.push_str("[link omitted]");
                let after = &rest[index..];
                let end = after
                    .find(|ch: char| {
                        ch.is_whitespace() || matches!(ch, '<' | '>' | '"' | '\'' | ')' | ']')
                    })
                    .unwrap_or(after.len());
                rest = &after[end..];
            }
            None => {
                out.push_str(rest);
                break;
            }
        }
    }
    out
}

fn clean_text(value: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in value.chars().take(max_chars) {
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    out.trim().to_owned()
}

fn safe_text(value: &str, max_chars: usize) -> String {
    escape_html(&redact_urls(&clean_text(value, max_chars)))
}

/// Format a timestamp for display with explicit timezone.
pub fn format_timestamp(value: DateTime<Utc>, timezone_preference: &str) -> String {
    let utc_text = value.to_rfc3339_opts(SecondsFormat::Secs, true);
    if timezone_preference.eq_ignore_ascii_case("utc") {
        format!("{utc_text} (UTC)")
    } else {
        let local = value.with_timezone(&Local);
        format!(
            "{} (local, UTC offset {}; stored as {utc_text})",
            local.format("%Y-%m-%d %H:%M:%S %:z"),
            local.format("%:z")
        )
    }
}

fn timezone_label(preference: &str) -> String {
    if preference.eq_ignore_ascii_case("utc") {
        "UTC (configured timezone: utc)".to_owned()
    } else {
        format!(
            "Local system time (configured timezone: local; current UTC offset {})",
            Local::now().format("%:z")
        )
    }
}

const REPORT_CSS: &str = r#"
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body { margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; line-height: 1.5; color: #16212b; background: #f4f6f8; }
main { max-width: 900px; margin: 0 auto; padding: 16px; }
header { background: #0f2740; color: #ffffff; padding: 20px 16px; }
header .wrap { max-width: 900px; margin: 0 auto; }
header h1 { margin: 0 0 4px 0; font-size: 1.45rem; letter-spacing: 0.02em; }
header p { margin: 0; color: #d7e5f3; font-size: 0.92rem; }
section, .card { background: #ffffff; border: 1px solid #d5dde5; border-radius: 8px; padding: 14px 16px; margin: 0 0 14px 0; }
h2 { font-size: 1.12rem; margin: 0 0 10px 0; color: #0f2740; }
h3 { font-size: 1rem; margin: 0 0 6px 0; }
p { margin: 0 0 8px 0; }
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th, td { text-align: left; vertical-align: top; padding: 6px 8px; border-bottom: 1px solid #e3e8ee; word-break: break-word; }
th { background: #eef3f7; color: #16212b; font-weight: 600; }
.meta th { width: 34%; }
.badge { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 0.78rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.03em; }
.sev-critical { background: #7a0b0b; color: #ffffff; }
.sev-high { background: #b3261e; color: #ffffff; }
.sev-medium { background: #8a4b00; color: #ffffff; }
.sev-low { background: #1e5b8f; color: #ffffff; }
.sev-info { background: #3d4b59; color: #ffffff; }
.warning { background: #fff4d6; border: 1px solid #d9a400; color: #3d2a00; border-radius: 6px; padding: 10px 12px; margin: 0 0 10px 0; }
.warning ul { margin: 6px 0 0 18px; padding: 0; }
.ok { color: #0b5d2e; font-weight: 600; }
.risk { color: #5a2d82; font-weight: 600; }
.evidence { margin: 6px 0 0 0; padding: 0; list-style: none; font-size: 0.88rem; }
.evidence li { padding: 3px 0; border-bottom: 1px dashed #e3e8ee; }
.evidence code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.85rem; }
.finding { border-left: 4px solid #5a6b7c; }
.finding.sev-critical-border { border-left-color: #7a0b0b; }
.finding.sev-high-border { border-left-color: #b3261e; }
.finding.sev-medium-border { border-left-color: #8a4b00; }
.muted { color: #51606e; font-size: 0.86rem; }
footer { color: #3d4b59; font-size: 0.85rem; padding: 8px 4px 24px 4px; }
a { color: #0b4f8a; }
@media (max-width: 600px) { main { padding: 10px; } section, .card { padding: 12px; } table, thead, tbody, th, td, tr { display: block; } thead { display: none; } td { border: none; padding: 3px 0; } tr { border-bottom: 1px solid #d5dde5; padding: 6px 0; } .meta th { width: auto; } }
@media print { body { background: #ffffff; } header { background: #ffffff; color: #000000; border-bottom: 2px solid #000000; } header p { color: #000000; } section, .card { break-inside: avoid; border: 1px solid #888888; } }
"#;

fn severity_badge(severity: Severity) -> String {
    format!(
        "<span class=\"badge sev-{}\">{}</span>",
        severity.as_str(),
        severity.as_str()
    )
}

/// Render a report snapshot as a standalone HTML document.
pub fn render_report(snapshot: &ReportSnapshot) -> String {
    let mut out = String::with_capacity(16 * 1024);
    let timezone = snapshot.timezone.clone();
    let _ = writeln!(
        out,
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta http-equiv=\"Content-Security-Policy\" content=\"{}\">\n<title>Sentinel {} - {}</title>\n<style>{}</style>\n</head>\n<body>\n<header><div class=\"wrap\"><h1>Sentinel</h1><p>{} &middot; {} &middot; local-first, read-only endpoint security monitor</p></div></header>\n<main>",
        escape_html(REPORT_CSP),
        snapshot.kind.title(),
        safe_text(&snapshot.device_label, 128),
        REPORT_CSS,
        safe_text(snapshot.kind.title(), 80),
        safe_text(&snapshot.device_label, 128),
    );

    // Meta section.
    let _ = writeln!(
        out,
        "<section><h2>Report metadata</h2><table class=\"meta\">"
    );
    let _ = writeln!(
        out,
        "<tr><th>Report type</th><td>{} ({})</td></tr>",
        safe_text(snapshot.kind.title(), 80),
        safe_text(snapshot.kind.as_str(), 32)
    );
    let _ = writeln!(
        out,
        "<tr><th>Report ID</th><td><code>{}</code></td></tr>",
        safe_text(&snapshot.report_id, 96)
    );
    let _ = writeln!(
        out,
        "<tr><th>Device</th><td>{}</td></tr>",
        safe_text(&snapshot.device_label, 128)
    );
    let os_text = match (&snapshot.os_name, &snapshot.os_version) {
        (Some(name), Some(version)) => format!("{name} {version}"),
        (Some(name), None) => name.clone(),
        (None, Some(version)) => format!("unknown OS {version}"),
        (None, None) => "unknown (OS information unavailable)".to_owned(),
    };
    let _ = writeln!(
        out,
        "<tr><th>Platform / OS</th><td>{} &middot; {}</td></tr>",
        safe_text(snapshot.platform.as_str(), 32),
        safe_text(&os_text, 200)
    );
    let generated_utc = snapshot
        .generated_at
        .to_rfc3339_opts(SecondsFormat::Secs, true);
    let _ = writeln!(
        out,
        "<tr><th>Generated</th><td>{}</td></tr>",
        safe_text(&format_timestamp(snapshot.generated_at, &timezone), 200)
    );
    let _ = writeln!(
        out,
        "<tr><th>Stored timestamp (UTC)</th><td>{}</td></tr>",
        safe_text(&generated_utc, 64)
    );
    let _ = writeln!(
        out,
        "<tr><th>Timezone</th><td>{}</td></tr>",
        safe_text(&timezone_label(&timezone), 160)
    );
    if let Some(start) = snapshot.interval_start {
        let _ = writeln!(
            out,
            "<tr><th>Interval start</th><td>{}</td></tr>",
            safe_text(&format_timestamp(start, &timezone), 200)
        );
    }
    match &snapshot.scan {
        Some(scan) => {
            let _ = writeln!(
                out,
                "<tr><th>Latest scan</th><td>#{} &middot; {} &middot; profile {} &middot; status {}</td></tr>",
                scan.id,
                safe_text(scan.kind.as_str(), 32),
                safe_text(&scan.profile, 32),
                safe_text(scan.status.as_str(), 32)
            );
            let _ = writeln!(
                out,
                "<tr><th>Scan started / finished</th><td>{} &rarr; {}</td></tr>",
                safe_text(&format_timestamp(scan.started_at, &timezone), 200),
                scan.finished_at
                    .map(|finished| safe_text(&format_timestamp(finished, &timezone), 200))
                    .unwrap_or_else(|| "not finished".to_owned())
            );
        }
        None => {
            let _ = writeln!(out, "<tr><th>Latest scan</th><td>none recorded</td></tr>");
        }
    }
    let _ = writeln!(out, "</table></section>");

    // Coverage and overall status.
    let warnings = snapshot.warnings();
    let coverage_complete = snapshot.coverage_complete();
    let _ = writeln!(out, "<section><h2>Overall status and coverage</h2>");
    if let Some(scan) = &snapshot.scan {
        let _ = writeln!(
            out,
            "<p>Coverage: <strong>{}</strong> ({} of {} enabled collectors fully successful; scan status: {}).</p>",
            if coverage_complete {
                "complete"
            } else {
                "INCOMPLETE"
            },
            scan.coverage_success,
            scan.coverage_total,
            safe_text(scan.status.as_str(), 32)
        );
    } else {
        let _ = writeln!(
            out,
            "<p>Coverage: <strong>UNKNOWN</strong> (no completed scan recorded).</p>"
        );
    }
    if let Some(health) = &snapshot.health {
        let _ = writeln!(
            out,
            "<p>Agent health: {} (last heartbeat: {}).</p>",
            safe_text(&health.status, 32),
            health
                .last_heartbeat_at
                .map(|at| safe_text(&format_timestamp(at, &timezone), 200))
                .unwrap_or_else(|| "unknown".to_owned())
        );
    }
    if let Some(feed) = &snapshot.feed_state {
        let _ = writeln!(
            out,
            "<p>Advisory feed: source <code>{}</code>, status <code>{}</code>, stale: {}, advisories: {}, last success: {}.</p>",
            safe_text(&feed.source, 120),
            safe_text(&feed.status, 40),
            feed.stale,
            feed.advisory_count,
            feed.last_success_at
                .map(|at| safe_text(&format_timestamp(at, &timezone), 200))
                .unwrap_or_else(|| "never".to_owned())
        );
    }
    if !warnings.is_empty() {
        let _ = writeln!(
            out,
            "<div class=\"warning\"><strong>Coverage and telemetry warnings</strong><ul>"
        );
        for warning in warnings.iter().take(MAX_REPORT_ERRORS) {
            let _ = writeln!(out, "<li>{}</li>", safe_text(warning, 600));
        }
        let _ = writeln!(out, "</ul></div>");
    } else {
        let _ = writeln!(
            out,
            "<p class=\"ok\">All enabled collectors reported full success for the latest scan.</p>"
        );
    }
    if !snapshot.collector_runs.is_empty() {
        let _ = writeln!(
            out,
            "<table><thead><tr><th>Collector</th><th>Status</th><th>Items</th><th>Errors</th></tr></thead><tbody>"
        );
        for run in snapshot.collector_runs.iter().take(40) {
            let errors = if run.errors.is_empty() {
                "none".to_owned()
            } else {
                run.errors
                    .iter()
                    .take(3)
                    .map(|error| format!("{}: {}", error.code, error.summary))
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                safe_text(&run.collector, 64),
                safe_text(run.status.as_str(), 32),
                run.item_count,
                safe_text(&errors, 400)
            );
        }
        let _ = writeln!(out, "</tbody></table>");
    }
    let _ = writeln!(out, "</section>");

    // Severity counts.
    let counts = &snapshot.severity_counts;
    let _ = writeln!(
        out,
        "<section><h2>Findings by severity</h2><table><thead><tr><th>Severity</th><th>Count</th></tr></thead><tbody>"
    );
    for (severity, count) in [
        (Severity::Critical, counts.critical),
        (Severity::High, counts.high),
        (Severity::Medium, counts.medium),
        (Severity::Low, counts.low),
        (Severity::Info, counts.info),
    ] {
        let _ = writeln!(
            out,
            "<tr><td>{}</td><td>{count}</td></tr>",
            severity_badge(severity)
        );
    }
    let _ = writeln!(
        out,
        "<tr><td><strong>Total</strong></td><td><strong>{}</strong></td></tr>",
        counts.total
    );
    let _ = writeln!(out, "</tbody></table></section>");

    // Change summary.
    if let Some(changes) = &snapshot.changes {
        let _ = writeln!(
            out,
            "<section><h2>Changes in interval</h2><table><thead><tr><th>New</th><th>Changed</th><th>Severity increased</th><th>Resolved</th><th>Reopened</th><th>Suppressed</th></tr></thead><tbody><tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr></tbody></table></section>",
            changes.new,
            changes.changed,
            changes.severity_increased,
            changes.resolved,
            changes.reopened,
            changes.suppressed
        );
    }

    // Findings.
    let _ = writeln!(
        out,
        "<section><h2>Findings ({})</h2>",
        snapshot.findings.len().min(MAX_REPORT_FINDINGS)
    );
    if snapshot.findings.is_empty() {
        let _ = writeln!(
            out,
            "<p>No findings are recorded in this snapshot. {} </p>",
            if coverage_complete {
                "Coverage was complete for the latest scan."
            } else {
                "Coverage was incomplete or unknown; absence of findings is not proof of a clean host."
            }
        );
    }
    let mut truncated = false;
    for finding in snapshot.findings.iter().take(MAX_REPORT_FINDINGS) {
        if out.len() > MAX_REPORT_BYTES.saturating_sub(6 * 1024) {
            truncated = true;
            break;
        }
        let sev = finding.severity.as_str();
        let _ = writeln!(
            out,
            "<article class=\"card finding sev-{sev}-border\"><h3>{} &middot; {} <span class=\"muted\">[{}]</span></h3>",
            severity_badge(finding.severity),
            safe_text(&finding.title, 240),
            safe_text(&finding.rule_id, 32)
        );
        let _ = writeln!(out, "<p>{}</p>", safe_text(&finding.summary, 1200));
        let _ = writeln!(out, "<table class=\"meta\">");
        let _ = writeln!(
            out,
            "<tr><th>Rule ID</th><td>{}</td></tr>",
            safe_text(&finding.rule_id, 32)
        );
        let _ = writeln!(
            out,
            "<tr><th>Status</th><td>{}</td></tr>",
            safe_text(finding.status.as_str(), 32)
        );
        let _ = writeln!(
            out,
            "<tr><th>Confidence</th><td>{}</td></tr>",
            safe_text(finding.confidence.as_str(), 32)
        );
        let _ = writeln!(
            out,
            "<tr><th>Source</th><td>{}</td></tr>",
            safe_text(&finding.source, 96)
        );
        let _ = writeln!(
            out,
            "<tr><th>First seen</th><td>{}</td></tr>",
            safe_text(&format_timestamp(finding.first_seen, &timezone), 200)
        );
        let _ = writeln!(
            out,
            "<tr><th>Last seen</th><td>{}</td></tr>",
            safe_text(&format_timestamp(finding.last_seen, &timezone), 200)
        );
        if let Some(resolved_at) = finding.resolved_at {
            let _ = writeln!(
                out,
                "<tr><th>Resolved at</th><td>{}</td></tr>",
                safe_text(&format_timestamp(resolved_at, &timezone), 200)
            );
        }
        let _ = writeln!(
            out,
            "<tr><th>Incident ID</th><td><code>{}</code></td></tr>",
            safe_text(&finding.incident_id, 64)
        );
        let _ = writeln!(
            out,
            "<tr><th>Risk score</th><td><span class=\"risk\">{}/100</span> (ordinal prioritization aid, not a probability of compromise; confidence {})</td></tr>",
            finding.risk_score,
            safe_text(finding.risk_confidence.as_str(), 32)
        );
        if !finding.risk_factors.is_empty() {
            let factors = finding
                .risk_factors
                .iter()
                .take(10)
                .map(|factor| format!("{:+} {}", factor.points, factor.description))
                .collect::<Vec<_>>()
                .join("; ");
            let _ = writeln!(
                out,
                "<tr><th>Risk factors</th><td>{}</td></tr>",
                safe_text(&factors, 1200)
            );
        }
        if finding.suppression_reason.is_some() {
            let _ = writeln!(
                out,
                "<tr><th>Suppression</th><td>{} (until {})</td></tr>",
                safe_text(finding.suppression_reason.as_deref().unwrap_or(""), 300),
                finding
                    .suppressed_until
                    .map(|until| safe_text(&format_timestamp(until, &timezone), 200))
                    .unwrap_or_else(|| "no expiry".to_owned())
            );
        }
        let _ = writeln!(out, "</table>");
        if !finding.evidence.is_empty() {
            let _ = writeln!(
                out,
                "<p class=\"muted\">Evidence</p><ul class=\"evidence\">"
            );
            for item in finding.evidence.iter().take(MAX_REPORT_EVIDENCE) {
                let _ = writeln!(
                    out,
                    "<li><strong>{}</strong>: <code>{}</code></li>",
                    safe_text(&item.label, 64),
                    safe_text(&item.value, 512)
                );
            }
            let _ = writeln!(out, "</ul>");
        }
        if !finding.remediation.is_empty() {
            let _ = writeln!(
                out,
                "<p class=\"muted\">Suggested investigation / remediation</p><ol>"
            );
            for step in finding.remediation.iter().take(MAX_REPORT_REMEDIATION) {
                let _ = writeln!(out, "<li>{}</li>", safe_text(step, 600));
            }
            let _ = writeln!(out, "</ol>");
        }
        let _ = writeln!(out, "</article>");
    }
    if snapshot.findings.len() > MAX_REPORT_FINDINGS || truncated {
        let _ = writeln!(
            out,
            "<div class=\"warning\">Report was truncated to respect size limits; open the local dashboard or generate a narrower report for the complete list.</div>"
        );
    }
    let _ = writeln!(out, "</section>");

    // Lifecycle events.
    if !snapshot.events.is_empty() {
        let _ = writeln!(
            out,
            "<section><h2>Recent lifecycle events</h2><table><thead><tr><th>Time</th><th>Type</th><th>Summary</th></tr></thead><tbody>"
        );
        for event in snapshot.events.iter().take(MAX_REPORT_EVENTS) {
            if out.len() > MAX_REPORT_BYTES.saturating_sub(2 * 1024) {
                break;
            }
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                safe_text(&format_timestamp(event.created_at, &timezone), 200),
                safe_text(event.event_type.as_str(), 32),
                safe_text(&event.summary, 500)
            );
        }
        let _ = writeln!(out, "</tbody></table></section>");
    }

    // Collector errors and limitations.
    let mut errors: Vec<String> = Vec::new();
    for run in &snapshot.collector_runs {
        for error in &run.errors {
            errors.push(format!(
                "{}: [{}] {}",
                run.collector, error.code, error.summary
            ));
        }
    }
    let _ = writeln!(out, "<section><h2>Collector errors and limitations</h2>");
    if errors.is_empty() {
        let _ = writeln!(
            out,
            "<p>No collector errors were reported for the latest scan. Missing telemetry is only known from recorded coverage information.</p>"
        );
    } else {
        let _ = writeln!(out, "<ul>");
        for error in errors.iter().take(MAX_REPORT_ERRORS) {
            let _ = writeln!(out, "<li>{}</li>", safe_text(error, 600));
        }
        if errors.len() > MAX_REPORT_ERRORS {
            let _ = writeln!(
                out,
                "<li>... {} additional error entries omitted</li>",
                errors.len() - MAX_REPORT_ERRORS
            );
        }
        let _ = writeln!(out, "</ul>");
    }
    let _ = writeln!(out, "</section>");

    let _ = writeln!(
        out,
        "<footer><p><strong>Sentinel</strong> is a local-first, read-only monitoring aid. Findings are evidence requiring interpretation, not proof of compromise. Risk score {}/100 is an explanatory prioritization aid and not a probability. Missing or partial telemetry is reported explicitly and must not be read as a clean result. No automatic blocking, quarantine, or remediation is performed.</p><p>Generated at {} by Sentinel v{}.</p></footer>\n</main>\n</body>\n</html>",
        100,
        safe_text(&generated_utc, 64),
        env!("CARGO_PKG_VERSION"),
    );
    if out.len() > MAX_REPORT_BYTES {
        // Keep the document valid even in extreme cases by rebuilding a short
        // notice in place of the body tail.
        let mut shortened = String::new();
        shortened.push_str("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
        let _ = write!(
            shortened,
            "<meta http-equiv=\"Content-Security-Policy\" content=\"{}\">",
            escape_html(REPORT_CSP)
        );
        shortened.push_str("<title>Sentinel report (size limit)</title></head><body><main><section><h2>Report size limit reached</h2><p>This report exceeded the maximum allowed size and was truncated. Generate a narrower report or use the local dashboard.</p></section></main></body></html>");
        return shortened;
    }
    out
}

/// Build a Telegram-safe alert message. Never includes URLs or secrets.
pub fn build_alert_message(
    device_label: &str,
    platform: &str,
    os_text: &str,
    event_label: &str,
    finding: &FindingRecord,
    attachment_filename: &str,
) -> String {
    let mut message = String::new();
    let _ = writeln!(message, "Sentinel alert [{event_label}]");
    let _ = writeln!(
        message,
        "Device: {} ({platform}; {os_text})",
        clean_text(device_label, 128)
    );
    let _ = writeln!(
        message,
        "Severity: {} | Rule: {}",
        finding.severity.as_str().to_ascii_uppercase(),
        clean_text(&finding.rule_id, 32)
    );
    let _ = writeln!(message, "Title: {}", clean_text(&finding.title, 200));
    let _ = writeln!(message, "Summary: {}", clean_text(&finding.summary, 800));
    let _ = writeln!(
        message,
        "First seen: {} | Last seen: {}",
        finding
            .first_seen
            .to_rfc3339_opts(SecondsFormat::Secs, true),
        finding.last_seen.to_rfc3339_opts(SecondsFormat::Secs, true)
    );
    let _ = writeln!(
        message,
        "Risk score: {}/100 (not a probability) | Confidence: {}",
        finding.risk_score,
        finding.confidence.as_str()
    );
    let _ = writeln!(message, "Report attachment: {attachment_filename}");
    let _ = writeln!(
        message,
        "Sentinel is a read-only monitoring aid; findings require interpretation and are not proof of compromise."
    );
    redact_urls(&message)
}

/// Build a Telegram-safe hourly summary message. Never includes URLs or secrets.
pub fn build_summary_message(snapshot: &ReportSnapshot, attachment_filename: &str) -> String {
    let mut message = String::new();
    let _ = writeln!(message, "Sentinel hourly summary");
    let _ = writeln!(
        message,
        "Device: {} ({})",
        clean_text(&snapshot.device_label, 128),
        snapshot.platform.as_str()
    );
    let window = match snapshot.interval_start {
        Some(start) => format!(
            "{} to {} (UTC)",
            start.to_rfc3339_opts(SecondsFormat::Secs, true),
            snapshot
                .generated_at
                .to_rfc3339_opts(SecondsFormat::Secs, true)
        ),
        None => format!(
            "ending {} (UTC)",
            snapshot
                .generated_at
                .to_rfc3339_opts(SecondsFormat::Secs, true)
        ),
    };
    let _ = writeln!(message, "Window: {window}");
    if let Some(changes) = &snapshot.changes {
        let _ = writeln!(
            message,
            "Changes: new {}, changed {}, resolved {}, reopened {}, severity increased {}, suppressed {}",
            changes.new,
            changes.changed,
            changes.resolved,
            changes.reopened,
            changes.severity_increased,
            changes.suppressed
        );
    }
    let counts = &snapshot.severity_counts;
    let _ = writeln!(
        message,
        "Active findings by severity: critical {}, high {}, medium {}, low {}, info {} (total {})",
        counts.critical, counts.high, counts.medium, counts.low, counts.info, counts.total
    );
    if let Some(scan) = &snapshot.scan {
        let _ = writeln!(
            message,
            "Latest scan #{}: {} (coverage {}/{})",
            scan.id,
            scan.status.as_str(),
            scan.coverage_success,
            scan.coverage_total
        );
    } else {
        let _ = writeln!(message, "Latest scan: none recorded (coverage unknown)");
    }
    for warning in snapshot.warnings() {
        let _ = writeln!(message, "Warning: {}", clean_text(&warning, 400));
    }
    let _ = writeln!(message, "Report attachment: {attachment_filename}");
    let _ = writeln!(
        message,
        "Absence of findings is not proof of a clean host. Sentinel is a read-only monitoring aid."
    );
    redact_urls(&message)
}

fn report_id_for(kind: ReportKind, now: DateTime<Utc>, seed: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(kind.as_str().as_bytes());
    hasher.update(b"|");
    hasher.update(now.to_rfc3339().as_bytes());
    hasher.update(b"|");
    hasher.update(seed.as_bytes());
    let digest: String = hasher
        .finalize()
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{}-{digest}", kind.as_str())
}

/// Build an incident snapshot for one finding.
#[allow(clippy::too_many_arguments)]
pub fn incident_snapshot(
    config: &Config,
    platform: Platform,
    os_name: Option<&str>,
    os_version: Option<&str>,
    scan: Option<&ScanRun>,
    collector_runs: &[CollectorRun],
    finding: &FindingRecord,
    related: &[FindingRecord],
    generated_at: DateTime<Utc>,
) -> ReportSnapshot {
    let mut findings = vec![finding.clone()];
    for item in related {
        if item.id != finding.id && findings.len() < MAX_REPORT_FINDINGS {
            findings.push(item.clone());
        }
    }
    let mut counts = SeverityCounts::default();
    for item in &findings {
        match item.severity {
            Severity::Info => counts.info += 1,
            Severity::Low => counts.low += 1,
            Severity::Medium => counts.medium += 1,
            Severity::High => counts.high += 1,
            Severity::Critical => counts.critical += 1,
        }
        counts.total += 1;
    }
    ReportSnapshot {
        kind: ReportKind::Incident,
        report_id: finding.incident_id.clone(),
        device_label: config.general.device_name.clone(),
        platform,
        os_name: os_name.map(str::to_owned),
        os_version: os_version.map(str::to_owned),
        generated_at,
        timezone: config.general.timezone.clone(),
        scan: scan.cloned(),
        collector_runs: collector_runs.to_vec(),
        severity_counts: counts,
        findings,
        events: Vec::new(),
        changes: None,
        feed_state: None,
        health: None,
        extra_warnings: Vec::new(),
        interval_start: None,
    }
}

/// Build a manual/full report snapshot from the current database state.
pub fn database_snapshot(
    store: &Store,
    config: &Config,
    kind: ReportKind,
    now: DateTime<Utc>,
) -> Result<ReportSnapshot, StorageError> {
    let scan = store.latest_scan()?;
    let collector_runs = match &scan {
        Some(scan) => store.collector_runs(scan.id)?,
        None => Vec::new(),
    };
    let (findings, _) = store.findings_filtered(&FindingFilter {
        limit: MAX_REPORT_FINDINGS as u32,
        ..FindingFilter::default()
    })?;
    let severity_counts = store.active_severity_counts()?;
    let events = store.recent_finding_events(now - chrono::Duration::hours(24), 80)?;
    let changes = Some(store.change_counts(now - chrono::Duration::hours(24))?);
    let feed_state = store.feed_state()?;
    let health = store.health()?;
    let os_name = scan.as_ref().and_then(|scan| scan.os_name.clone());
    let os_version = scan.as_ref().and_then(|scan| scan.os_version.clone());
    let platform = scan
        .as_ref()
        .map(|scan| scan.platform)
        .unwrap_or_else(Platform::detect);
    let report_id = scan
        .as_ref()
        .map(|scan| format!("scan-{}", scan.id))
        .unwrap_or_else(|| report_id_for(kind, now, &config.general.device_name));
    Ok(ReportSnapshot {
        kind,
        report_id,
        device_label: config.general.device_name.clone(),
        platform,
        os_name,
        os_version,
        generated_at: now,
        timezone: config.general.timezone.clone(),
        scan,
        collector_runs,
        severity_counts,
        findings,
        events,
        changes,
        feed_state,
        health,
        extra_warnings: Vec::new(),
        interval_start: None,
    })
}

/// Build an hourly summary snapshot since `interval_start`.
pub fn hourly_snapshot(
    store: &Store,
    config: &Config,
    now: DateTime<Utc>,
    interval_start: DateTime<Utc>,
) -> Result<ReportSnapshot, StorageError> {
    let mut snapshot = database_snapshot(store, config, ReportKind::Hourly, now)?;
    let events = store.recent_finding_events(interval_start, 200)?;
    let changes = store.change_counts(interval_start)?;
    let mut seen_ids = std::collections::BTreeSet::new();
    let mut findings = Vec::new();
    for event in &events {
        if seen_ids.insert(event.finding_id) {
            if let Some(finding) = store.finding_by_id(event.finding_id)? {
                findings.push(finding);
            }
        }
    }
    for finding in store.active_findings(200)? {
        if matches!(finding.severity, Severity::High | Severity::Critical)
            && seen_ids.insert(finding.id)
        {
            findings.push(finding);
        }
    }
    findings.truncate(MAX_REPORT_FINDINGS);
    let mut counts = SeverityCounts::default();
    for finding in &findings {
        match finding.severity {
            Severity::Info => counts.info += 1,
            Severity::Low => counts.low += 1,
            Severity::Medium => counts.medium += 1,
            Severity::High => counts.high += 1,
            Severity::Critical => counts.critical += 1,
        }
        counts.total += 1;
    }
    snapshot.kind = ReportKind::Hourly;
    snapshot.report_id = format!("hourly-{}", interval_start.format("%Y%m%dT%H%MZ"));
    snapshot.findings = findings;
    snapshot.events = events;
    snapshot.severity_counts = counts;
    snapshot.changes = Some(changes);
    snapshot.interval_start = Some(interval_start);
    Ok(snapshot)
}

/// Render generator status (implemented).
pub fn status() -> crate::model::CollectorStatus {
    crate::model::CollectorStatus::Success
}

/// Whether an hourly summary is meaningful enough to send by default.
pub fn hourly_summary_has_content(snapshot: &ReportSnapshot, send_empty: bool) -> bool {
    if send_empty {
        return true;
    }
    snapshot
        .changes
        .as_ref()
        .is_some_and(|changes| changes.total() > 0)
        || snapshot.findings.iter().any(|finding| {
            matches!(finding.severity, Severity::High | Severity::Critical)
                && matches!(
                    finding.status,
                    crate::model::FindingStatus::New | crate::model::FindingStatus::Open
                )
        })
}

#[cfg(test)]
fn sample_finding(id: i64) -> FindingRecord {
    use crate::model::{Confidence, EvidenceItem, FindingStatus, RiskFactor};
    use chrono::TimeZone;
    let at = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).single().unwrap();
    FindingRecord {
        id,
        fingerprint: "a".repeat(64),
        rule_id: "NET-002".to_owned(),
        title: "Listening service bound beyond loopback".to_owned(),
        summary: "Listener on 0.0.0.0:8080".to_owned(),
        severity: Severity::High,
        confidence: Confidence::High,
        source: "listening_ports".to_owned(),
        entity_key: "tcp|0.0.0.0:8080".to_owned(),
        status: FindingStatus::New,
        first_seen: at,
        last_seen: at,
        resolved_at: None,
        evidence: vec![EvidenceItem::new("bind_address", "0.0.0.0")],
        remediation: vec!["Review the listener".to_owned()],
        risk_score: 70,
        risk_factors: vec![RiskFactor {
            description: "Base score from highest active severity (high)".to_owned(),
            points: 60,
        }],
        risk_confidence: Confidence::High,
        incident_id: "INC-0123456789ab".to_owned(),
        correlation_key: "socket:tcp|0.0.0.0:8080".to_owned(),
        last_notified_at: None,
        suppression_reason: None,
        suppressed_until: None,
    }
}

#[cfg(test)]
fn sample_snapshot(kind: ReportKind, findings: Vec<FindingRecord>) -> ReportSnapshot {
    use crate::model::{CollectorError, CollectorStatus, ScanKind};
    use chrono::TimeZone;
    let now = Utc.with_ymd_and_hms(2026, 1, 2, 4, 0, 0).single().unwrap();
    ReportSnapshot {
        kind,
        report_id: "manual-1234".to_owned(),
        device_label: "test-laptop".to_owned(),
        platform: Platform::Windows,
        os_name: Some("Windows 11 Pro".to_owned()),
        os_version: Some("24H2".to_owned()),
        generated_at: now,
        timezone: "utc".to_owned(),
        scan: Some(ScanRun {
            id: 1,
            kind: ScanKind::Manual,
            profile: "full".to_owned(),
            started_at: now,
            finished_at: Some(now),
            status: ScanRunStatus::Partial,
            device_label: "test-laptop".to_owned(),
            platform: Platform::Windows,
            os_name: Some("Windows 11 Pro".to_owned()),
            os_version: Some("24H2".to_owned()),
            coverage_total: 2,
            coverage_success: 1,
            summary: Some("partial".to_owned()),
        }),
        collector_runs: vec![
            CollectorRun {
                id: 1,
                scan_id: 1,
                collector: "listening_ports".to_owned(),
                status: CollectorStatus::Success,
                started_at: now,
                finished_at: now,
                item_count: 3,
                errors: Vec::new(),
            },
            CollectorRun {
                id: 2,
                scan_id: 1,
                collector: "authentication_events".to_owned(),
                status: CollectorStatus::PermissionRequired,
                started_at: now,
                finished_at: now,
                item_count: 0,
                errors: vec![CollectorError::new(
                    "permission_required",
                    "Event Log requires elevation",
                )],
            },
        ],
        severity_counts: SeverityCounts {
            high: findings.len() as u64,
            total: findings.len() as u64,
            ..SeverityCounts::default()
        },
        findings,
        events: Vec::new(),
        changes: Some(ChangeCounts::default()),
        feed_state: None,
        health: None,
        extra_warnings: Vec::new(),
        interval_start: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::FindingDraft;
    use chrono::TimeZone;

    #[test]
    fn html_escape_handles_hostile_strings() {
        assert_eq!(
            escape_html("<script>alert('x' & \"y\")</script>"),
            "&lt;script&gt;alert(&#39;x&#39; &amp; &quot;y&quot;)&lt;/script&gt;"
        );
        assert_eq!(escape_html("plain"), "plain");
    }

    #[test]
    fn report_escapes_injection_and_is_self_contained() {
        let mut finding = sample_finding(1);
        finding.title = "<script>alert('pwn')</script>".to_owned();
        finding.summary = "<img src=x onerror=alert(1)>".to_owned();
        finding.evidence = vec![crate::model::EvidenceItem::new(
            "name",
            "\" onmouseover=\"alert(1)",
        )];
        finding.remediation = vec!["<b>click</b>".to_owned()];
        let html = render_report(&sample_snapshot(ReportKind::Incident, vec![finding]));
        assert!(!html.contains("<script>alert"));
        assert!(!html.contains("<img src=x"));
        assert!(!html.contains("\" onmouseover=\""));
        assert!(html.contains("&lt;script&gt;alert(&#39;pwn&#39;)&lt;/script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("Content-Security-Policy"));
        assert!(html.contains("viewport"));
        assert!(html.contains("@media print"));
        assert!(html.contains("@media (max-width: 600px)"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
        assert!(!html.contains("127.0.0.1:8787"));
        assert!(!html.contains("javascript:"));
        assert!(html.contains("not proof of compromise"));
        assert!(html.contains("not a probability"));
    }

    #[test]
    fn partial_scan_warnings_are_rendered() {
        let html = render_report(&sample_snapshot(ReportKind::Full, vec![sample_finding(1)]));
        assert!(html.contains("INCOMPLETE"));
        assert!(html.contains("1/2 enabled collectors"));
        assert!(html.contains("permission_required"));
        assert!(html.contains("Event Log requires elevation"));
        assert!(html.contains("absence of findings is not proof of a clean host"));
    }

    #[test]
    fn no_scan_snapshot_is_unknown_not_clean() {
        let mut snapshot = sample_snapshot(ReportKind::Manual, Vec::new());
        snapshot.scan = None;
        snapshot.collector_runs.clear();
        let html = render_report(&snapshot);
        assert!(html.contains("UNKNOWN"));
        assert!(html.contains("No completed scan is recorded"));
        assert!(html.contains("not proof of a clean host"));
    }

    #[test]
    fn report_redacts_urls_from_untrusted_text() {
        let mut finding = sample_finding(1);
        finding.summary =
            "see http://127.0.0.1:8787/findings/1 and https://example.invalid/x".to_owned();
        let html = render_report(&sample_snapshot(ReportKind::Incident, vec![finding]));
        assert!(!html.contains("127.0.0.1:8787"));
        assert!(!html.contains("example.invalid"));
        assert!(html.contains("[link omitted]"));
    }

    #[test]
    fn report_is_bounded_in_size() {
        let findings = (0..200).map(sample_finding).collect::<Vec<_>>();
        let html = render_report(&sample_snapshot(ReportKind::Manual, findings));
        assert!(html.len() <= MAX_REPORT_BYTES);
        assert!(html.contains("truncated") || html.contains("Findings (60)"));
        assert!(html.ends_with("</html>\n") || html.ends_with("</html>"));
    }

    #[test]
    fn report_file_writer_is_atomic_and_refuses_overwrite() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("reports").join("sample.html");
        let original = "<!DOCTYPE html><html><body>original</body></html>";
        write_report_file(&path, original).expect("write report");
        assert_eq!(fs::read_to_string(&path).expect("read report"), original);

        let err = write_report_file(&path, "replacement").expect_err("must not overwrite");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            fs::read_to_string(&path).expect("read report"),
            original,
            "existing report content must be unchanged"
        );

        let entries: Vec<String> = fs::read_dir(path.parent().expect("parent"))
            .expect("read reports dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(entries, vec!["sample.html"], "no temp files may remain");

        let blocker = dir.path().join("blocker");
        fs::write(&blocker, "not a directory").expect("write blocker");
        let nested = blocker.join("report.html");
        assert!(write_report_file(&nested, "<html></html>").is_err());
        let root_entries: Vec<String> = fs::read_dir(dir.path())
            .expect("read root")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert!(root_entries.contains(&"blocker".to_owned()));
        assert!(
            root_entries.iter().all(|name| !name.contains(".tmp")),
            "failed writes must clean up temporary files: {root_entries:?}"
        );
    }

    #[test]
    fn report_filename_is_stable_and_sanitized() {
        let at = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).single().unwrap();
        let name = report_filename(ReportKind::Incident, at, "INC-0123456789ab");
        assert_eq!(
            name,
            "sentinel-incident-20260102T030405Z-INC-0123456789ab.html"
        );
        let hostile = report_filename(ReportKind::Manual, at, "../../evil name<>");
        assert!(!hostile.contains('/'));
        assert!(!hostile.contains('<'));
        assert!(hostile.starts_with("sentinel-manual-20260102T030405Z-"));
    }

    #[test]
    fn alert_message_has_required_fields_and_no_urls() {
        let mut finding = sample_finding(1);
        finding.summary = "callback to http://127.0.0.1:8787".to_owned();
        let message = build_alert_message(
            "laptop-1",
            "windows",
            "Windows 11 24H2",
            "new",
            &finding,
            "sentinel-incident-1.html",
        );
        assert!(message.contains("laptop-1"));
        assert!(message.contains("windows"));
        assert!(message.contains("HIGH"));
        assert!(message.contains("NET-002"));
        assert!(message.contains("First seen"));
        assert!(message.contains("sentinel-incident-1.html"));
        assert!(message.contains("not proof of compromise"));
        assert!(!message.contains("127.0.0.1:8787"));
        assert!(!message.contains("http://"));
    }

    #[test]
    fn hourly_snapshot_and_empty_policy() {
        let mut store = Store::open_in_memory().unwrap();
        let config = Config::default();
        let now = Utc::now();
        let snapshot =
            hourly_snapshot(&store, &config, now, now - chrono::Duration::hours(1)).unwrap();
        assert!(!hourly_summary_has_content(&snapshot, false));
        assert!(hourly_summary_has_content(&snapshot, true));

        let scan_id = store
            .start_scan(
                crate::model::ScanKind::Hourly,
                now,
                "full",
                "test",
                Platform::Windows,
            )
            .unwrap();
        store
            .finish_scan(
                scan_id,
                now,
                ScanRunStatus::Success,
                1,
                1,
                Some("Windows 11"),
                Some("24H2"),
                "ok",
            )
            .unwrap();
        use crate::storage::ApplyRequest;
        let draft = FindingDraft {
            rule_id: "NET-001".to_owned(),
            title: "New listener".to_owned(),
            summary: "listener".to_owned(),
            severity: Severity::Medium,
            confidence: crate::model::Confidence::High,
            source: "listening_ports".to_owned(),
            entity_key: "tcp|127.0.0.1:9000".to_owned(),
            correlation_key: "socket:tcp|127.0.0.1:9000".to_owned(),
            evidence: Vec::new(),
            remediation: Vec::new(),
        };
        store
            .apply_detections(
                ApplyRequest {
                    scan_id,
                    now,
                    drafts: &[draft],
                    resolvable_rules: &std::collections::BTreeSet::new(),
                    alert_min_severity: Severity::Medium,
                    notifications_enabled: false,
                    deduplicate: true,
                    coverage_complete: true,
                    coverage_warning: "",
                },
                |_| None,
            )
            .unwrap();
        let snapshot =
            hourly_snapshot(&store, &config, now, now - chrono::Duration::hours(1)).unwrap();
        assert_eq!(snapshot.kind, ReportKind::Hourly);
        assert!(snapshot.changes.is_some());
        assert!(snapshot.findings.iter().any(|f| f.rule_id == "NET-001"));
        let html = render_report(&snapshot);
        assert!(html.contains("Hourly Summary"));
        assert!(html.contains("Changes in interval"));
        assert!(html.contains("Recent lifecycle events"));
    }

    #[test]
    fn database_snapshot_handles_empty_database_as_unknown() {
        let store = Store::open_in_memory().unwrap();
        let config = Config::default();
        let snapshot = database_snapshot(&store, &config, ReportKind::Manual, Utc::now()).unwrap();
        assert!(snapshot.scan.is_none());
        assert!(!snapshot.coverage_complete());
        let html = render_report(&snapshot);
        assert!(html.contains("UNKNOWN"));
        assert!(html.contains("Manual Snapshot Report"));
    }
}
