//! Local-only read-only dashboard (Phase 08).
//!
//! Locked product decision: the dashboard binds exclusively to
//! `127.0.0.1:8787`. The address and port are compile-time constants and are
//! intentionally not configurable. The server exposes read-only GET pages and
//! bounded JSON endpoints only; there are no state-changing routes and no CORS
//! headers.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};

use axum::extract::{Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::Value;
use thiserror::Error;
use tokio::net::TcpListener;

use crate::config::Config;
use crate::model::{
    CollectorStatus, FindingRecord, FindingStatus, ScanRunStatus, Severity, SocketEntry, clean_text,
};
use crate::reports::{escape_html, format_timestamp, redact_urls};
use crate::security::TelegramSecrets;
use crate::storage::{
    CollectorRun, FeedState, FindingEventRecord, FindingFilter, HealthRecord, ObservationRecord,
    OutboxCounts, OutboxJob, ScanRun, SeverityCounts, StorageError, Store, suppression_is_active,
};

/// Locked dashboard bind address. Not configurable.
pub const BIND_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787);

/// Strict Content Security Policy for dashboard pages and API responses.
pub const DASHBOARD_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Maximum page size accepted by dashboard pages and APIs.
pub const MAX_PAGE_LIMIT: u32 = 200;
/// Default page size for paginated endpoints.
pub const DEFAULT_PAGE_LIMIT: u32 = 50;
/// Maximum pagination offset accepted by dashboard endpoints.
pub const MAX_PAGE_OFFSET: u32 = 1_000_000;
/// Maximum rows rendered in a single HTML table.
const MAX_HTML_ROWS: usize = 500;
/// Maximum untrusted filter text length.
const MAX_FILTER_CHARS: usize = 64;
/// Heartbeat age after which the overview reports stale agent health.
const STALE_HEARTBEAT_SECONDS: i64 = 120;

/// Error returned when a dashboard bind address is not the locked loopback address.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("dashboard must bind to 127.0.0.1 only, got {0}")]
pub struct BindPolicyError(pub SocketAddr);

/// Reject any dashboard bind address other than IPv4 loopback `127.0.0.1`.
pub fn ensure_loopback(addr: SocketAddr) -> Result<(), BindPolicyError> {
    if addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) {
        Ok(())
    } else {
        Err(BindPolicyError(addr))
    }
}

/// Dashboard implementation status.
pub fn status() -> CollectorStatus {
    CollectorStatus::Success
}

/// Shared read-only dashboard state.
#[derive(Clone)]
pub struct DashboardState {
    store: Arc<Mutex<Store>>,
    config: Arc<Config>,
    secrets: TelegramSecrets,
}

impl DashboardState {
    /// Create dashboard state from a shared store, configuration, and secrets.
    pub fn new(store: Arc<Mutex<Store>>, config: Config, secrets: TelegramSecrets) -> Self {
        Self {
            store,
            config: Arc::new(config),
            secrets,
        }
    }

    /// Create dashboard state loading Telegram credential presence from the
    /// process environment. Secret values are retained only for presence checks
    /// and are never rendered.
    pub fn from_env(store: Arc<Mutex<Store>>, config: Config) -> Self {
        Self::new(store, config, TelegramSecrets::from_env())
    }

    fn lock_store(&self) -> Result<MutexGuard<'_, Store>, ()> {
        self.store.lock().map_err(|_| ())
    }
}

/// Bind the locked loopback dashboard address.
pub async fn bind_default() -> std::io::Result<TcpListener> {
    ensure_loopback(BIND_ADDR)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err.to_string()))?;
    let listener = TcpListener::bind(BIND_ADDR).await?;
    let local = listener.local_addr()?;
    ensure_loopback(local)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err.to_string()))?;
    Ok(listener)
}

/// Serve the dashboard on an already-bound loopback listener.
pub async fn serve(listener: TcpListener, state: DashboardState) -> std::io::Result<()> {
    serve_with_shutdown(listener, state, std::future::pending::<()>()).await
}

/// Serve the dashboard until `shutdown` resolves.
pub async fn serve_with_shutdown<F>(
    listener: TcpListener,
    state: DashboardState,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let addr = listener.local_addr()?;
    ensure_loopback(addr)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err.to_string()))?;
    let app = router(state, addr.port());
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
}

/// Build the read-only dashboard router. `port` is the local listening port,
/// used to validate the Host header and block DNS-rebinding requests.
pub fn router(state: DashboardState, port: u16) -> Router {
    Router::new()
        .route("/", get(page_overview))
        .route("/findings", get(page_findings))
        .route("/findings/{id}", get(page_finding_detail))
        .route("/network", get(page_network))
        .route("/software", get(page_software))
        .route("/scans", get(page_scans))
        .route("/notifications", get(page_notifications))
        .route("/settings", get(page_settings))
        .route("/api/overview", get(api_overview))
        .route("/api/findings", get(api_findings))
        .route("/api/findings/{id}", get(api_finding_detail))
        .route("/api/scans", get(api_scans))
        .route("/api/scans/{id}", get(api_scan_detail))
        .route("/api/network", get(api_network))
        .route("/api/software", get(api_software))
        .route("/api/notifications", get(api_notifications))
        .route("/api/settings", get(api_settings))
        .fallback(not_found)
        .layer(middleware::from_fn(move |request, next| {
            guard_and_headers(port, request, next)
        }))
        .with_state(state)
}

async fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "Not found",
    )
        .into_response()
}

fn host_allowed(headers: &HeaderMap, port: u16) -> bool {
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let host = host.trim().to_ascii_lowercase();
    if host == format!("127.0.0.1:{port}") || host == format!("localhost:{port}") {
        return true;
    }
    port == 80 && (host == "127.0.0.1" || host == "localhost")
}

async fn guard_and_headers(port: u16, request: Request, next: Next) -> Response {
    let mut response = if host_allowed(request.headers(), port) {
        next.run(request).await
    } else {
        (
            StatusCode::BAD_REQUEST,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            "Invalid Host header; this dashboard is only served on the loopback address.",
        )
            .into_response()
    };
    let headers = response.headers_mut();
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(DASHBOARD_CSP),
    );
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    headers.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    response
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

struct PageError {
    status: StatusCode,
    message: String,
}

impl PageError {
    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn internal() -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "Internal dashboard error; details were not exposed.".to_owned(),
        }
    }
}

impl From<StorageError> for PageError {
    fn from(err: StorageError) -> Self {
        tracing::warn!(error = %err, "dashboard storage error");
        Self::internal()
    }
}

impl IntoResponse for PageError {
    fn into_response(self) -> Response {
        let body = format!(
            "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Sentinel dashboard error</title><style>{DASHBOARD_CSS}</style></head><body><main><section><h2>Request failed</h2><p>{}</p><p><a href=\"/\">Back to overview</a></p></section></main></body></html>",
            escape_html(&redact_urls(&self.message))
        );
        (self.status, Html(body)).into_response()
    }
}

struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }

    fn internal() -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "internal dashboard error".to_owned(),
        }
    }
}

impl From<StorageError> for ApiError {
    fn from(err: StorageError) -> Self {
        tracing::warn!(error = %err, "dashboard API storage error");
        Self::internal()
    }
}

#[derive(Serialize)]
struct ApiErrorBody {
    error: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ApiErrorBody {
                error: self.message,
            }),
        )
            .into_response()
    }
}

fn lock_or_page(state: &DashboardState) -> Result<MutexGuard<'_, Store>, PageError> {
    state.lock_store().map_err(|_| PageError::internal())
}

fn lock_or_api(state: &DashboardState) -> Result<MutexGuard<'_, Store>, ApiError> {
    state.lock_store().map_err(|_| ApiError::internal())
}

// ---------------------------------------------------------------------------
// Context views
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct OverviewView {
    generated_at: DateTime<Utc>,
    health: Option<HealthRecord>,
    latest_scan: Option<ScanRun>,
    collector_runs: Vec<CollectorRun>,
    severity_counts: SeverityCounts,
    feed_state: Option<FeedState>,
    outbox: OutboxCounts,
    warnings: Vec<String>,
}

fn build_overview(
    store: &Store,
    config: &Config,
    secrets: &TelegramSecrets,
    now: DateTime<Utc>,
) -> Result<OverviewView, StorageError> {
    let health = store.health()?;
    let latest_scan = store.latest_scan()?;
    let collector_runs = match &latest_scan {
        Some(scan) => store.collector_runs(scan.id)?,
        None => Vec::new(),
    };
    let severity_counts = store.active_severity_counts()?;
    let feed_state = store.feed_state()?;
    let outbox = store.outbox_counts()?;
    let warnings = coverage_warnings(
        now,
        config,
        secrets,
        health.as_ref(),
        latest_scan.as_ref(),
        &collector_runs,
        feed_state.as_ref(),
        &outbox,
    );
    Ok(OverviewView {
        generated_at: now,
        health,
        latest_scan,
        collector_runs,
        severity_counts,
        feed_state,
        outbox,
        warnings,
    })
}

#[allow(clippy::too_many_arguments)]
fn coverage_warnings(
    now: DateTime<Utc>,
    config: &Config,
    secrets: &TelegramSecrets,
    health: Option<&HealthRecord>,
    latest_scan: Option<&ScanRun>,
    collector_runs: &[CollectorRun],
    feed_state: Option<&FeedState>,
    outbox: &OutboxCounts,
) -> Vec<String> {
    let mut warnings = Vec::new();
    match latest_scan {
        None => warnings.push(
            "No scan is recorded yet; telemetry coverage is unknown. Absence of findings is not proof of a clean host."
                .to_owned(),
        ),
        Some(scan) => {
            if scan.finished_at.is_none() {
                warnings.push(
                    "The latest scan did not finish; interrupted scans are never treated as successful."
                        .to_owned(),
                );
            }
            if scan.coverage_total == 0 {
                warnings.push(
                    "The latest scan attempted no collectors; coverage is unknown and absence of findings is not proof of a clean host."
                        .to_owned(),
                );
            } else if scan.coverage_success < scan.coverage_total
                || scan.status != ScanRunStatus::Success
            {
                warnings.push(format!(
                    "Incomplete coverage: {}/{} enabled collectors fully successful (scan status: {}). Absence of findings is not proof of a clean host.",
                    scan.coverage_success, scan.coverage_total, scan.status
                ));
            }
            for run in collector_runs {
                if run.status != CollectorStatus::Success {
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
        }
    }
    match health {
        None => warnings.push("Agent health has not been recorded yet.".to_owned()),
        Some(health) => {
            if health.status == "degraded" {
                warnings.push(format!(
                    "Agent health is degraded{}.",
                    health
                        .detail
                        .as_deref()
                        .map(|detail| format!(": {detail}"))
                        .unwrap_or_default()
                ));
            } else if health.status == "stopped" || health.status == "stopping" {
                warnings.push(format!(
                    "The Sentinel agent is not running (last status: {}).",
                    health.status
                ));
            }
            if let Some(heartbeat) = health.last_heartbeat_at {
                let age = now.signed_duration_since(heartbeat);
                if age.num_seconds() > STALE_HEARTBEAT_SECONDS {
                    warnings.push(format!(
                        "Heartbeat is stale (last heartbeat at {}, {} seconds ago).",
                        heartbeat.to_rfc3339_opts(SecondsFormat::Secs, true),
                        age.num_seconds()
                    ));
                }
            }
        }
    }
    match feed_state {
        Some(feed) if feed.stale || feed.status != "fresh" => warnings.push(format!(
            "Vulnerability advisory feed status is `{}` (stale: {}); vulnerability matching may be incomplete or based on cached data{}.",
            feed.status,
            feed.stale,
            feed.error
                .as_deref()
                .map(|error| format!(": {error}"))
                .unwrap_or_default()
        )),
        Some(_) => {}
        None => warnings.push(
            "Vulnerability advisory feed has not been checked yet; vulnerability matching coverage is unknown."
                .to_owned(),
        ),
    }
    if outbox.failed > 0 {
        warnings.push(format!(
            "{} notification delivery job(s) failed permanently; review notifications and diagnostics.",
            outbox.failed
        ));
    }
    if config.telegram.enabled && !secrets.is_complete() {
        warnings.push(
            "Telegram delivery is enabled but required credentials are missing from the environment."
                .to_owned(),
        );
    }
    warnings
}

fn software_vulnerability_findings(store: &Store) -> Result<Vec<FindingRecord>, StorageError> {
    let mut findings = Vec::new();
    for rule_id in ["VULN-001", "VULN-002"] {
        let (mut rows, _) = store.findings_filtered(&FindingFilter {
            rule_id: Some(rule_id.to_owned()),
            limit: 100,
            ..FindingFilter::default()
        })?;
        findings.append(&mut rows);
    }
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.last_seen.cmp(&a.last_seen))
            .then_with(|| b.id.cmp(&a.id))
    });
    findings.truncate(100);
    Ok(findings)
}

// ---------------------------------------------------------------------------
// Query helpers
// ---------------------------------------------------------------------------

fn param<'a>(params: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    params
        .get(key)
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
}

fn bounded_param<'a>(
    params: &'a HashMap<String, String>,
    key: &str,
) -> Result<Option<&'a str>, String> {
    match param(params, key) {
        Some(value) if value.chars().count() > MAX_FILTER_CHARS => Err(format!(
            "query parameter `{key}` exceeds {MAX_FILTER_CHARS} characters"
        )),
        other => Ok(other),
    }
}

fn parse_pagination(params: &HashMap<String, String>) -> Result<(u32, u32), String> {
    let limit = match param(params, "limit") {
        Some(raw) => raw
            .parse::<u32>()
            .map_err(|_| "query parameter `limit` must be an unsigned integer".to_owned())?
            .clamp(1, MAX_PAGE_LIMIT),
        None => DEFAULT_PAGE_LIMIT,
    };
    let offset = match param(params, "offset") {
        Some(raw) => raw
            .parse::<u32>()
            .map_err(|_| "query parameter `offset` must be an unsigned integer".to_owned())?
            .min(MAX_PAGE_OFFSET),
        None => 0,
    };
    Ok((limit, offset))
}

fn parse_filter(params: &HashMap<String, String>) -> Result<FindingFilter, String> {
    let severity = match bounded_param(params, "severity")? {
        Some(raw) => Some(
            raw.parse::<Severity>()
                .map_err(|_| "query parameter `severity` is not a valid severity".to_owned())?,
        ),
        None => None,
    };
    let status = match bounded_param(params, "status")? {
        Some(raw) => Some(
            raw.parse::<FindingStatus>()
                .map_err(|_| "query parameter `status` is not a valid finding status".to_owned())?,
        ),
        None => None,
    };
    let rule_id = bounded_param(params, "rule")?.map(str::to_owned);
    let from = parse_time_param(params, "from")?;
    let to = parse_time_param(params, "to")?;
    let (limit, offset) = parse_pagination(params)?;
    Ok(FindingFilter {
        severity,
        status,
        rule_id,
        from,
        to,
        limit,
        offset,
    })
}

fn parse_time_param(
    params: &HashMap<String, String>,
    key: &str,
) -> Result<Option<DateTime<Utc>>, String> {
    match bounded_param(params, key)? {
        Some(raw) => DateTime::parse_from_rfc3339(raw)
            .map(|parsed| Some(parsed.with_timezone(&Utc)))
            .map_err(|_| {
                format!("query parameter `{key}` must be an RFC 3339 timestamp with timezone")
            }),
        None => Ok(None),
    }
}

fn encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn findings_href(filter: &FindingFilter, limit: u32, offset: u32) -> String {
    let mut query = String::new();
    let mut push = |key: &str, value: &str| {
        if !query.is_empty() {
            query.push('&');
        }
        let _ = write!(query, "{key}={}", encode_component(value));
    };
    if let Some(severity) = filter.severity {
        push("severity", severity.as_str());
    }
    if let Some(status) = filter.status {
        push("status", status.as_str());
    }
    if let Some(rule) = &filter.rule_id {
        push("rule", rule);
    }
    if let Some(from) = filter.from {
        push("from", &from.to_rfc3339_opts(SecondsFormat::Secs, true));
    }
    if let Some(to) = filter.to {
        push("to", &to.to_rfc3339_opts(SecondsFormat::Secs, true));
    }
    push("limit", &limit.to_string());
    push("offset", &offset.to_string());
    format!("/findings?{query}")
}

// ---------------------------------------------------------------------------
// HTML primitives
// ---------------------------------------------------------------------------

fn safe(value: &str, max_chars: usize) -> String {
    escape_html(&redact_urls(&clean_text(value, max_chars)))
}

fn fmt_time(value: DateTime<Utc>, timezone: &str) -> String {
    escape_html(&format_timestamp(value, timezone))
}

fn fmt_opt_time(value: Option<DateTime<Utc>>, timezone: &str) -> String {
    match value {
        Some(value) => fmt_time(value, timezone),
        None => "not recorded".to_owned(),
    }
}

fn severity_badge(severity: Severity) -> String {
    format!(
        "<span class=\"badge sev-{}\">{}</span>",
        severity.as_str(),
        severity.as_str()
    )
}

fn status_badge(status: &str) -> String {
    let class = match status {
        "success" | "new" => "ok",
        "partial" | "degraded" | "open" => "warn-badge",
        "failed" | "critical" => "bad",
        _ => "muted-badge",
    };
    format!(
        "<span class=\"badge {class}\">{}</span>",
        escape_html(&clean_text(status, 32))
    )
}

fn warning_box(warnings: &[String]) -> String {
    if warnings.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "<section class=\"warning\" role=\"alert\"><strong>Coverage and health warnings</strong><ul>",
    );
    for warning in warnings {
        let _ = write!(out, "<li>{}</li>", safe(warning, 600));
    }
    out.push_str("</ul></section>");
    out
}

fn shell(config: &Config, title: &str, active: &str, body: &str) -> String {
    let nav_items = [
        ("/", "Overview", "overview"),
        ("/findings", "Findings", "findings"),
        ("/network", "Network", "network"),
        ("/software", "Software", "software"),
        ("/scans", "Scans", "scans"),
        ("/notifications", "Notifications", "notifications"),
        ("/settings", "Settings", "settings"),
    ];
    let mut nav = String::new();
    for (href, label, key) in nav_items {
        let class = if key == active {
            "nav-link active"
        } else {
            "nav-link"
        };
        let _ = write!(nav, "<a class=\"{class}\" href=\"{href}\">{label}</a>");
    }
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta http-equiv=\"Content-Security-Policy\" content=\"{}\"><title>Sentinel - {}</title><style>{DASHBOARD_CSS}</style></head><body><header><div class=\"wrap\"><h1>Sentinel</h1><p>Read-only local dashboard &middot; {} &middot; loopback only (127.0.0.1:8787)</p><nav>{nav}</nav></div></header><main>{body}<footer><p>Sentinel is a local-first, read-only monitoring aid. Findings are evidence requiring interpretation, not proof of compromise. Missing or partial telemetry is reported explicitly and must not be read as a clean result. No automatic blocking, quarantine, or remediation is performed.</p><p>Displayed times: {}</p></footer></main></body></html>",
        escape_html(DASHBOARD_CSP),
        safe(title, 80),
        safe(&config.general.device_name, 128),
        escape_html(if config.general.timezone.eq_ignore_ascii_case("utc") {
            "UTC (configured timezone: utc)"
        } else {
            "local system time with explicit UTC offset (configured timezone: local); stored in UTC"
        }),
    )
}

// ---------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------

async fn page_overview(State(state): State<DashboardState>) -> Result<Html<String>, PageError> {
    let now = Utc::now();
    let store = lock_or_page(&state)?;
    let overview = build_overview(&store, &state.config, &state.secrets, now)?;
    let audit = store.audit_entries(10)?;
    drop(store);

    let tz = &state.config.general.timezone;
    let mut body = String::new();
    body.push_str(&warning_box(&overview.warnings));
    body.push_str("<section><h2>Host overview</h2><table class=\"meta\">");
    let _ = write!(
        body,
        "<tr><th>Device label</th><td>{}</td></tr>",
        safe(&state.config.general.device_name, 128)
    );
    let _ = write!(
        body,
        "<tr><th>Platform</th><td>{}</td></tr>",
        overview
            .latest_scan
            .as_ref()
            .map(|scan| safe(scan.platform.as_str(), 32))
            .unwrap_or_else(|| "unknown (no scan recorded)".to_owned())
    );
    let _ = write!(
        body,
        "<tr><th>Operating system</th><td>{}</td></tr>",
        match (&overview.latest_scan, &overview.latest_scan) {
            (Some(scan), _) => safe(
                format!(
                    "{} {}",
                    scan.os_name.as_deref().unwrap_or("unknown"),
                    scan.os_version.as_deref().unwrap_or("")
                )
                .trim(),
                160
            ),
            _ => "unknown (no scan recorded)".to_owned(),
        }
    );
    let _ = write!(
        body,
        "<tr><th>Agent health</th><td>{}{}</td></tr>",
        overview
            .health
            .as_ref()
            .map(|health| status_badge(&health.status))
            .unwrap_or_else(|| status_badge("unknown")),
        overview
            .health
            .as_ref()
            .and_then(|health| health.detail.as_deref())
            .map(|detail| format!(" {}", safe(detail, 300)))
            .unwrap_or_default()
    );
    let _ = write!(
        body,
        "<tr><th>Last heartbeat</th><td>{}</td></tr>",
        fmt_opt_time(
            overview
                .health
                .as_ref()
                .and_then(|health| health.last_heartbeat_at),
            tz
        )
    );
    let _ = write!(
        body,
        "<tr><th>Last full scan</th><td>{}</td></tr>",
        fmt_opt_time(
            overview
                .health
                .as_ref()
                .and_then(|health| health.last_full_scan_at),
            tz
        )
    );
    let _ = write!(
        body,
        "<tr><th>Last port scan</th><td>{}</td></tr>",
        fmt_opt_time(
            overview
                .health
                .as_ref()
                .and_then(|health| health.last_port_scan_at),
            tz
        )
    );
    match &overview.latest_scan {
        Some(scan) => {
            let _ = write!(
                body,
                "<tr><th>Latest scan</th><td>#{} ({}, profile {}) {} &middot; finished {}</td></tr>",
                scan.id,
                safe(scan.kind.as_str(), 32),
                safe(&scan.profile, 32),
                status_badge(scan.status.as_str()),
                fmt_opt_time(scan.finished_at, tz)
            );
            let _ = write!(
                body,
                "<tr><th>Latest coverage</th><td>{}/{} enabled collectors fully successful</td></tr>",
                scan.coverage_success, scan.coverage_total
            );
            if let Some(summary) = &scan.summary {
                let _ = write!(
                    body,
                    "<tr><th>Scan summary</th><td>{}</td></tr>",
                    safe(summary, 1000)
                );
            }
        }
        None => {
            let _ = write!(
                body,
                "<tr><th>Latest scan</th><td>No scan is recorded; coverage is unknown.</td></tr>"
            );
        }
    }
    let _ = write!(
        body,
        "<tr><th>Vulnerability feed</th><td>{}</td></tr>",
        match &overview.feed_state {
            Some(feed) => format!(
                "{} ({}, {} advisories, stale: {})",
                safe(&feed.status, 32),
                safe(&feed.source, 120),
                feed.advisory_count,
                feed.stale
            ),
            None => "not checked yet".to_owned(),
        }
    );
    let _ = write!(
        body,
        "<tr><th>Notification outbox</th><td>{} pending &middot; {} delivered &middot; {} failed</td></tr>",
        overview.outbox.pending, overview.outbox.delivered, overview.outbox.failed
    );
    body.push_str("</table></section>");

    body.push_str("<section><h2>Active findings by severity</h2><div class=\"cards\">");
    let counts = &overview.severity_counts;
    for (label, count, class) in [
        ("Critical", counts.critical, "card critical"),
        ("High", counts.high, "card high"),
        ("Medium", counts.medium, "card medium"),
        ("Low", counts.low, "card low"),
        ("Info", counts.info, "card info"),
    ] {
        let _ = write!(
            body,
            "<div class=\"{class}\"><div class=\"count\">{count}</div><div>{label}</div></div>"
        );
    }
    let _ = write!(
        body,
        "</div><p>Total active findings: {}. <a href=\"/findings\">Open findings</a></p></section>",
        counts.total
    );

    body.push_str("<section><h2>Collector coverage (latest scan)</h2>");
    if overview.collector_runs.is_empty() {
        body.push_str("<p>No collector runs are recorded for the latest scan.</p>");
    } else {
        body.push_str("<table><thead><tr><th>Collector</th><th>Status</th><th>Items</th><th>Errors</th></tr></thead><tbody>");
        for run in &overview.collector_runs {
            let errors = run
                .errors
                .iter()
                .map(|error| format!("{}: {}", error.code, error.summary))
                .collect::<Vec<_>>()
                .join("; ");
            let _ = write!(
                body,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                safe(&run.collector, 64),
                status_badge(run.status.as_str()),
                run.item_count,
                if errors.is_empty() {
                    String::new()
                } else {
                    safe(&errors, 600)
                }
            );
        }
        body.push_str("</tbody></table>");
    }
    body.push_str("</section>");

    body.push_str("<section><h2>Recent explicit actions (audit)</h2>");
    if audit.is_empty() {
        body.push_str("<p>No recorded baseline, suppression, or retention actions yet.</p>");
    } else {
        body.push_str("<table><thead><tr><th>When</th><th>Action</th><th>Entity</th><th>Detail</th></tr></thead><tbody>");
        for entry in &audit {
            let _ = write!(
                body,
                "<tr><td>{}</td><td>{}</td><td>{}:{}</td><td>{}</td></tr>",
                fmt_time(entry.created_at, tz),
                safe(&entry.event_type, 64),
                safe(&entry.entity_kind, 64),
                safe(&entry.entity_key, 256),
                safe(&entry.detail.to_string(), 400)
            );
        }
        body.push_str("</tbody></table>");
    }
    body.push_str("</section>");

    Ok(Html(shell(&state.config, "Overview", "overview", &body)))
}

async fn page_findings(
    State(state): State<DashboardState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Html<String>, PageError> {
    let filter = parse_filter(&params).map_err(PageError::bad_request)?;
    let limit = filter.limit;
    let offset = filter.offset;
    let store = lock_or_page(&state)?;
    let (findings, total) = store.findings_filtered(&filter)?;
    let severity_counts = store.active_severity_counts()?;
    drop(store);
    let tz = &state.config.general.timezone;

    let mut body = String::new();
    body.push_str(
        "<section><h2>Findings</h2><p>Filter by severity, status, rule, or UTC last-seen range. All queries are read-only and parameterized.</p>",
    );
    body.push_str("<form method=\"get\" action=\"/findings\" class=\"filters\">");
    body.push_str("<label>Severity <select name=\"severity\">");
    body.push_str("<option value=\"\">any</option>");
    for severity in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        let selected = if filter.severity == Some(severity) {
            " selected"
        } else {
            ""
        };
        let _ = write!(
            body,
            "<option value=\"{}\"{selected}>{}</option>",
            severity.as_str(),
            severity.as_str()
        );
    }
    body.push_str("</select></label>");
    body.push_str("<label>Status <select name=\"status\">");
    body.push_str("<option value=\"\">any</option>");
    for (value, label) in [
        ("new", "new"),
        ("open", "open"),
        ("resolved", "resolved"),
        ("suppressed", "suppressed"),
    ] {
        let selected = if filter.status.map(FindingStatus::as_str) == Some(value) {
            " selected"
        } else {
            ""
        };
        let _ = write!(body, "<option value=\"{value}\"{selected}>{label}</option>");
    }
    body.push_str("</select></label>");
    let _ = write!(
        body,
        "<label>Rule <input name=\"rule\" maxlength=\"{MAX_FILTER_CHARS}\" value=\"{}\"></label>",
        filter
            .rule_id
            .as_deref()
            .map(escape_html)
            .unwrap_or_default()
    );
    let _ = write!(
        body,
        "<label>From (UTC) <input name=\"from\" placeholder=\"2026-01-02T03:04:05Z\" value=\"{}\"></label>",
        filter
            .from
            .map(|value| escape_html(&value.to_rfc3339_opts(SecondsFormat::Secs, true)))
            .unwrap_or_default()
    );
    let _ = write!(
        body,
        "<label>To (UTC) <input name=\"to\" placeholder=\"2026-01-02T04:04:05Z\" value=\"{}\"></label>",
        filter
            .to
            .map(|value| escape_html(&value.to_rfc3339_opts(SecondsFormat::Secs, true)))
            .unwrap_or_default()
    );
    let _ = write!(
        body,
        "<label>Limit <input name=\"limit\" type=\"number\" min=\"1\" max=\"{MAX_PAGE_LIMIT}\" value=\"{limit}\"></label>"
    );
    body.push_str(
        "<button type=\"submit\">Apply filters</button> <a href=\"/findings\">Reset</a></form>",
    );
    let _ = write!(
        body,
        "<p>Showing {} of {} matching finding(s). Active by severity: critical {}, high {}, medium {}, low {}, info {}.</p>",
        findings.len(),
        total,
        severity_counts.critical,
        severity_counts.high,
        severity_counts.medium,
        severity_counts.low,
        severity_counts.info
    );
    if findings.is_empty() {
        body.push_str(
            "<p>No findings match this filter. Absence of findings is not proof of a clean host; check coverage and collector errors.</p>",
        );
    } else {
        body.push_str("<table><thead><tr><th>ID</th><th>Severity</th><th>Status</th><th>Rule</th><th>Title</th><th>Entity</th><th>Last seen</th></tr></thead><tbody>");
        for finding in &findings {
            let _ = write!(
                body,
                "<tr><td><a href=\"/findings/{}\">#{}</a></td><td>{}</td><td>{}</td><td>{}</td><td>{}<div class=\"muted\">{}</div></td><td>{}</td><td>{}</td></tr>",
                finding.id,
                finding.id,
                severity_badge(finding.severity),
                status_badge(finding.status.as_str()),
                safe(&finding.rule_id, 32),
                safe(&finding.title, 200),
                safe(&finding.summary, 300),
                safe(&finding.entity_key, 256),
                fmt_time(finding.last_seen, tz)
            );
        }
        body.push_str("</tbody></table>");
    }
    body.push_str("<p class=\"pager\">");
    if offset > 0 {
        let prev = offset.saturating_sub(limit);
        let _ = write!(
            body,
            "<a href=\"{}\">Previous page</a>",
            escape_html(&findings_href(&filter, limit, prev))
        );
    }
    if offset + (findings.len() as u32) < total.min(u64::from(u32::MAX)) as u32 {
        let next = offset.saturating_add(limit).min(MAX_PAGE_OFFSET);
        if next > offset {
            let _ = write!(
                body,
                " <a href=\"{}\">Next page</a>",
                escape_html(&findings_href(&filter, limit, next))
            );
        }
    }
    body.push_str("</p></section>");

    Ok(Html(shell(&state.config, "Findings", "findings", &body)))
}

async fn page_finding_detail(
    State(state): State<DashboardState>,
    AxumPath(raw_id): AxumPath<String>,
) -> Result<Html<String>, PageError> {
    let finding_id = parse_id(&raw_id).ok_or_else(|| PageError::not_found("Finding not found"))?;
    let store = lock_or_page(&state)?;
    let Some(finding) = store.finding_by_id(finding_id)? else {
        return Err(PageError::not_found("Finding not found"));
    };
    let events = store.finding_events(finding.id, 100)?;
    drop(store);
    let tz = &state.config.general.timezone;

    let body = render_finding_detail(&state.config, &finding, &events, tz);
    Ok(Html(shell(
        &state.config,
        &format!("Finding #{}", finding.id),
        "findings",
        &body,
    )))
}

fn render_finding_detail(
    config: &Config,
    finding: &FindingRecord,
    events: &[FindingEventRecord],
    tz: &str,
) -> String {
    let mut body = String::new();
    let _ = write!(
        body,
        "<p><a href=\"/findings\">Back to findings</a></p><section><h2>Finding #{} &middot; {}</h2>",
        finding.id,
        severity_badge(finding.severity)
    );
    let _ = write!(
        body,
        "<p><strong>{}</strong></p><p>{}</p>",
        safe(&finding.title, 200),
        safe(&finding.summary, 1000)
    );
    body.push_str("<table class=\"meta\">");
    let _ = write!(
        body,
        "<tr><th>Rule</th><td>{}</td></tr>",
        safe(&finding.rule_id, 32)
    );
    let _ = write!(
        body,
        "<tr><th>Status</th><td>{}</td></tr>",
        status_badge(finding.status.as_str())
    );
    let _ = write!(
        body,
        "<tr><th>Severity / confidence</th><td>{} / {}</td></tr>",
        severity_badge(finding.severity),
        safe(finding.confidence.as_str(), 16)
    );
    let _ = write!(
        body,
        "<tr><th>Source collector</th><td>{}</td></tr>",
        safe(&finding.source, 64)
    );
    let _ = write!(
        body,
        "<tr><th>Incident ID</th><td>{}</td></tr>",
        safe(&finding.incident_id, 64)
    );
    let _ = write!(
        body,
        "<tr><th>Entity key</th><td>{}</td></tr>",
        safe(&finding.entity_key, 256)
    );
    let _ = write!(
        body,
        "<tr><th>Correlation key</th><td>{}</td></tr>",
        safe(&finding.correlation_key, 256)
    );
    let _ = write!(
        body,
        "<tr><th>Fingerprint</th><td>{}</td></tr>",
        safe(&finding.fingerprint, 80)
    );
    let _ = write!(
        body,
        "<tr><th>First seen</th><td>{}</td></tr>",
        fmt_time(finding.first_seen, tz)
    );
    let _ = write!(
        body,
        "<tr><th>Last seen</th><td>{}</td></tr>",
        fmt_time(finding.last_seen, tz)
    );
    let _ = write!(
        body,
        "<tr><th>Resolved at</th><td>{}</td></tr>",
        fmt_opt_time(finding.resolved_at, tz)
    );
    let _ = write!(
        body,
        "<tr><th>Risk score</th><td>{}/100 (explanatory, not a probability) &middot; confidence {}</td></tr>",
        finding.risk_score,
        safe(finding.risk_confidence.as_str(), 16)
    );
    let _ = write!(
        body,
        "<tr><th>Suppression</th><td>{}</td></tr>",
        match (&finding.suppression_reason, finding.suppressed_until) {
            (Some(reason), Some(until)) =>
                format!("{} (until {})", safe(reason, 300), fmt_time(until, tz)),
            (Some(reason), None) => safe(reason, 300),
            (None, _) => "not suppressed".to_owned(),
        }
    );
    let _ = write!(
        body,
        "<tr><th>Display timezone</th><td>{}</td></tr>",
        safe(
            if config.general.timezone.eq_ignore_ascii_case("utc") {
                "UTC"
            } else {
                "local time (explicit UTC offset); stored in UTC"
            },
            120
        )
    );
    body.push_str("</table></section>");

    body.push_str("<section><h2>Evidence</h2>");
    if finding.evidence.is_empty() {
        body.push_str("<p>No evidence items recorded.</p>");
    } else {
        body.push_str("<ul class=\"evidence\">");
        for item in finding.evidence.iter().take(64) {
            let _ = write!(
                body,
                "<li><code>{}</code>: {}</li>",
                safe(&item.label, 64),
                safe(&item.value, 512)
            );
        }
        body.push_str("</ul>");
    }
    body.push_str("</section>");

    body.push_str("<section><h2>Suggested investigation steps</h2>");
    if finding.remediation.is_empty() {
        body.push_str("<p>No remediation guidance recorded.</p>");
    } else {
        body.push_str("<ol>");
        for step in finding.remediation.iter().take(16) {
            let _ = write!(body, "<li>{}</li>", safe(step, 500));
        }
        body.push_str("</ol>");
    }
    body.push_str("</section>");

    body.push_str("<section><h2>Risk factors</h2>");
    if finding.risk_factors.is_empty() {
        body.push_str("<p>No risk factors recorded.</p>");
    } else {
        body.push_str("<ul>");
        for factor in finding.risk_factors.iter().take(32) {
            let _ = write!(
                body,
                "<li>{} (+{})</li>",
                safe(&factor.description, 300),
                factor.points
            );
        }
        body.push_str("</ul>");
    }
    body.push_str("</section>");

    body.push_str("<section><h2>Finding history</h2>");
    if events.is_empty() {
        body.push_str("<p>No lifecycle events recorded.</p>");
    } else {
        body.push_str("<table><thead><tr><th>When</th><th>Event</th><th>Severity change</th><th>Summary</th></tr></thead><tbody>");
        for event in events {
            let _ = write!(
                body,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                fmt_time(event.created_at, tz),
                safe(event.event_type.as_str(), 32),
                match (event.from_severity, event.to_severity) {
                    (Some(from), Some(to)) => format!("{} &rarr; {}", from.as_str(), to.as_str()),
                    _ => "&mdash;".to_owned(),
                },
                safe(&event.summary, 500)
            );
        }
        body.push_str("</tbody></table>");
    }
    body.push_str("</section>");
    body
}

fn parse_id(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 19 {
        return None;
    }
    trimmed.parse::<i64>().ok().filter(|id| *id > 0)
}

async fn page_network(
    State(state): State<DashboardState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Html<String>, PageError> {
    let limit = match param(&params, "limit") {
        Some(raw) => raw
            .parse::<u32>()
            .map_err(|_| {
                PageError::bad_request("query parameter `limit` must be an unsigned integer")
            })?
            .clamp(1, MAX_PAGE_LIMIT) as usize,
        None => 200,
    };
    let store = lock_or_page(&state)?;
    let observation = store.latest_observation("sockets", "snapshot")?;
    let latest_port_scan = store.latest_scan_of_kinds(&[
        crate::model::ScanKind::Startup,
        crate::model::ScanKind::Hourly,
        crate::model::ScanKind::Manual,
        crate::model::ScanKind::Continuous,
    ])?;
    let health = store.health()?;
    drop(store);
    let tz = &state.config.general.timezone;

    let mut body = String::new();
    body.push_str("<section><h2>Network endpoints</h2>");
    let _ = write!(
        body,
        "<p>Last port scan: {} &middot; latest scan #{} {}</p>",
        fmt_opt_time(
            health.as_ref().and_then(|health| health.last_port_scan_at),
            tz
        ),
        latest_port_scan
            .as_ref()
            .map(|scan| scan.id.to_string())
            .unwrap_or_else(|| "none".to_owned()),
        latest_port_scan
            .as_ref()
            .map(|scan| status_badge(scan.status.as_str()))
            .unwrap_or_default()
    );
    body.push_str("<p class=\"muted\">Listening endpoints are observations, not proof that a service is reachable or malicious. Missing ownership is shown as unknown.</p>");
    let Some(observation) = observation else {
        body.push_str("<p>No socket observation is recorded yet; coverage is unknown. Missing telemetry is not proof that no listener exists.</p></section>");
        return Ok(Html(shell(&state.config, "Network", "network", &body)));
    };
    let data = &observation.data;
    let status = data
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let count = data.get("count").and_then(Value::as_u64).unwrap_or(0);
    let listening = data
        .get("listening_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let _ = write!(
        body,
        "<p>Observation at {} &middot; collector status: {} &middot; {} endpoint(s), {} listening/bound observed.</p>",
        fmt_time(observation.observed_at, tz),
        status_badge(status),
        count,
        listening
    );
    if status != "success" {
        body.push_str("<p class=\"warning\">Socket coverage was incomplete for this observation; treat missing entries as unknown, not as closed.</p>");
    }
    let items: Vec<SocketEntry> = data
        .get("items")
        .cloned()
        .and_then(|value| serde_json::from_value(value).ok())
        .unwrap_or_default();
    if items.is_empty() {
        body.push_str("<p>No socket items were present in the latest observation.</p>");
    } else {
        body.push_str("<table><thead><tr><th>Protocol</th><th>Local endpoint</th><th>Remote</th><th>State</th><th>PID</th><th>Process</th><th>Scope</th><th>Listening</th></tr></thead><tbody>");
        for socket in items.iter().take(limit.min(MAX_HTML_ROWS)) {
            let remote = match (socket.remote_address, socket.remote_port) {
                (Some(address), Some(port)) => format!("{address}:{port}"),
                (Some(address), None) => address.to_string(),
                _ => "—".to_owned(),
            };
            let scope = socket.bind_scope();
            let _ = write!(
                body,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                safe(socket.protocol.as_str(), 8),
                safe(&socket.endpoint(), 80),
                safe(&remote, 80),
                safe(socket.state.as_str(), 32),
                socket
                    .pid
                    .map(|pid| pid.to_string())
                    .unwrap_or_else(|| "unknown".to_owned()),
                socket
                    .process_name
                    .as_deref()
                    .map(|name| safe(name, 128))
                    .unwrap_or_else(|| "unknown".to_owned()),
                safe(scope.as_str(), 24),
                if socket.is_listening { "yes" } else { "no" }
            );
        }
        body.push_str("</tbody></table>");
        if items.len() > limit.min(MAX_HTML_ROWS) {
            let _ = write!(
                body,
                "<p class=\"muted\">Showing {} of {} observed endpoints; use the API for bounded pagination.</p>",
                limit.min(MAX_HTML_ROWS),
                items.len()
            );
        }
    }
    body.push_str("</section>");
    Ok(Html(shell(&state.config, "Network", "network", &body)))
}

async fn page_software(
    State(state): State<DashboardState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Html<String>, PageError> {
    let limit = match param(&params, "limit") {
        Some(raw) => raw
            .parse::<u32>()
            .map_err(|_| {
                PageError::bad_request("query parameter `limit` must be an unsigned integer")
            })?
            .clamp(1, MAX_PAGE_LIMIT) as usize,
        None => 200,
    };
    let store = lock_or_page(&state)?;
    let observation = store.latest_observation("software", "snapshot")?;
    let feed_state = store.feed_state()?;
    let vuln_findings = software_vulnerability_findings(&store)?;
    drop(store);
    let tz = &state.config.general.timezone;

    let mut body = String::new();
    body.push_str("<section><h2>Installed software</h2>");
    if let Some(observation) = &observation {
        let data = &observation.data;
        let status = data
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let count = data.get("count").and_then(Value::as_u64).unwrap_or(0);
        let _ = write!(
            body,
            "<p>Observation at {} &middot; collector status: {} &middot; {} item(s) observed.</p>",
            fmt_time(observation.observed_at, tz),
            status_badge(status),
            count
        );
        if status != "success" {
            body.push_str("<p class=\"warning\">Software coverage was incomplete for this observation; missing entries are unknown, not absent.</p>");
        }
        #[derive(serde::Deserialize)]
        struct SoftwareItem {
            name: String,
            version: Option<String>,
            publisher: Option<String>,
            source: String,
        }
        let items: Vec<SoftwareItem> = data
            .get("items")
            .cloned()
            .and_then(|value| serde_json::from_value(value).ok())
            .unwrap_or_default();
        if items.is_empty() {
            body.push_str("<p>No software items were present in the latest observation.</p>");
        } else {
            body.push_str("<table><thead><tr><th>Name</th><th>Version</th><th>Publisher</th><th>Source</th></tr></thead><tbody>");
            for item in items.iter().take(limit.min(MAX_HTML_ROWS)) {
                let _ = write!(
                    body,
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    safe(&item.name, 200),
                    safe(item.version.as_deref().unwrap_or("unknown"), 80),
                    safe(item.publisher.as_deref().unwrap_or("unknown"), 160),
                    safe(&item.source, 48)
                );
            }
            body.push_str("</tbody></table>");
            if items.len() > limit.min(MAX_HTML_ROWS) {
                let _ = write!(
                    body,
                    "<p class=\"muted\">Showing {} of {} observed items.</p>",
                    limit.min(MAX_HTML_ROWS),
                    items.len()
                );
            }
        }
    } else {
        body.push_str("<p>No software observation is recorded yet; software inventory coverage is unknown.</p>");
    }
    body.push_str("</section>");

    body.push_str("<section><h2>Vulnerability feed and matches</h2>");
    match &feed_state {
        Some(feed) => {
            let _ = write!(
                body,
                "<p>Feed status: {} &middot; source: {} &middot; advisories: {} &middot; last success: {} &middot; stale: {}</p>",
                status_badge(&feed.status),
                safe(&feed.source, 120),
                feed.advisory_count,
                fmt_opt_time(feed.last_success_at, tz),
                feed.stale
            );
            if let Some(error) = &feed.error {
                let _ = write!(body, "<p class=\"warning\">{}</p>", safe(error, 500));
            }
            if feed.stale || feed.status != "fresh" {
                body.push_str("<p class=\"warning\">Vulnerability matching from a stale, cached, or unavailable feed is incomplete and cannot prove a host is unaffected.</p>");
            }
        }
        None => body.push_str("<p>No vulnerability feed check is recorded yet; vulnerability coverage is unknown.</p>"),
    }
    if vuln_findings.is_empty() {
        body.push_str("<p>No vulnerability findings are recorded. This is not proof that all installed software is unaffected.</p>");
    } else {
        body.push_str("<table><thead><tr><th>ID</th><th>Severity</th><th>Rule</th><th>Title</th><th>Status</th></tr></thead><tbody>");
        for finding in &vuln_findings {
            let _ = write!(
                body,
                "<tr><td><a href=\"/findings/{}\">#{}</a></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                finding.id,
                finding.id,
                severity_badge(finding.severity),
                safe(&finding.rule_id, 32),
                safe(&finding.title, 200),
                status_badge(finding.status.as_str())
            );
        }
        body.push_str("</tbody></table>");
    }
    body.push_str("</section>");
    Ok(Html(shell(&state.config, "Software", "software", &body)))
}

async fn page_scans(
    State(state): State<DashboardState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Html<String>, PageError> {
    let limit = match param(&params, "limit") {
        Some(raw) => raw
            .parse::<u32>()
            .map_err(|_| {
                PageError::bad_request("query parameter `limit` must be an unsigned integer")
            })?
            .clamp(1, MAX_PAGE_LIMIT),
        None => 50,
    };
    let selected_scan = match param(&params, "scan") {
        Some(raw) => Some(parse_id(raw).ok_or_else(|| {
            PageError::bad_request("query parameter `scan` must be a positive integer")
        })?),
        None => None,
    };
    let store = lock_or_page(&state)?;
    let scans = store.scans(limit)?;
    let selected = match selected_scan {
        Some(id) => store.scan_by_id(id)?,
        None => store.latest_scan()?,
    };
    let runs = match &selected {
        Some(scan) => store.collector_runs(scan.id)?,
        None => Vec::new(),
    };
    drop(store);
    let tz = &state.config.general.timezone;

    let mut body = String::new();
    body.push_str("<section><h2>Scan history</h2>");
    if scans.is_empty() {
        body.push_str("<p>No scans are recorded yet. Coverage is unknown.</p>");
    } else {
        body.push_str("<table><thead><tr><th>ID</th><th>Kind</th><th>Profile</th><th>Status</th><th>Coverage</th><th>Started</th><th>Finished</th></tr></thead><tbody>");
        for scan in &scans {
            let _ = write!(
                body,
                "<tr><td><a href=\"/scans?scan={}\">#{}</a></td><td>{}</td><td>{}</td><td>{}</td><td>{}/{}</td><td>{}</td><td>{}</td></tr>",
                scan.id,
                scan.id,
                safe(scan.kind.as_str(), 32),
                safe(&scan.profile, 32),
                status_badge(scan.status.as_str()),
                scan.coverage_success,
                scan.coverage_total,
                fmt_time(scan.started_at, tz),
                fmt_opt_time(scan.finished_at, tz)
            );
        }
        body.push_str("</tbody></table>");
    }
    body.push_str("</section>");

    body.push_str("<section><h2>Collector runs</h2>");
    match &selected {
        None => body.push_str("<p>No scan selected.</p>"),
        Some(scan) => {
            let _ = write!(
                body,
                "<p>Scan #{} ({}, profile {}) {}</p>",
                scan.id,
                safe(scan.kind.as_str(), 32),
                safe(&scan.profile, 32),
                status_badge(scan.status.as_str())
            );
            if let Some(summary) = &scan.summary {
                let _ = write!(body, "<p>{}</p>", safe(summary, 1000));
            }
            if runs.is_empty() {
                body.push_str("<p>No collector runs are recorded for this scan.</p>");
            } else {
                body.push_str("<table><thead><tr><th>Collector</th><th>Status</th><th>Items</th><th>Errors</th></tr></thead><tbody>");
                for run in &runs {
                    let errors = run
                        .errors
                        .iter()
                        .map(|error| format!("{}: {}", error.code, error.summary))
                        .collect::<Vec<_>>()
                        .join("; ");
                    let _ = write!(
                        body,
                        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                        safe(&run.collector, 64),
                        status_badge(run.status.as_str()),
                        run.item_count,
                        if errors.is_empty() {
                            "—".to_owned()
                        } else {
                            safe(&errors, 600)
                        }
                    );
                }
                body.push_str("</tbody></table>");
            }
        }
    }
    body.push_str("</section>");
    Ok(Html(shell(&state.config, "Scans", "scans", &body)))
}

async fn page_notifications(
    State(state): State<DashboardState>,
) -> Result<Html<String>, PageError> {
    let store = lock_or_page(&state)?;
    let counts = store.outbox_counts()?;
    let jobs = store.outbox_jobs(100)?;
    drop(store);
    let tz = &state.config.general.timezone;

    let mut body = String::new();
    body.push_str("<section><h2>Notification outbox</h2>");
    let _ = write!(
        body,
        "<p>{} pending &middot; {} delivered &middot; {} failed. Telegram is {}. Reports are attached as standalone HTML; dashboard links are never included.</p>",
        counts.pending,
        counts.delivered,
        counts.failed,
        if state.config.telegram.enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    if jobs.is_empty() {
        body.push_str("<p>No notification jobs are recorded yet.</p>");
    } else {
        body.push_str("<table><thead><tr><th>ID</th><th>Kind</th><th>Status</th><th>Attempts</th><th>Next attempt</th><th>Created</th><th>Delivered</th><th>Last error</th></tr></thead><tbody>");
        for job in &jobs {
            let _ = write!(
                body,
                "<tr><td>#{}</td><td>{}</td><td>{}</td><td>{} / {}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                job.id,
                safe(&job.kind, 32),
                status_badge(&job.status),
                job.attempts,
                job.max_attempts,
                fmt_time(job.next_attempt_at, tz),
                fmt_time(job.created_at, tz),
                fmt_opt_time(job.delivered_at, tz),
                job.last_error
                    .as_deref()
                    .map(|error| safe(error, 300))
                    .unwrap_or_default()
            );
        }
        body.push_str("</tbody></table>");
    }
    body.push_str("</section>");
    Ok(Html(shell(
        &state.config,
        "Notifications",
        "notifications",
        &body,
    )))
}

#[derive(Serialize)]
struct SettingsView {
    version: &'static str,
    device_name: String,
    timezone: String,
    database_path: String,
    data_retention_days: u32,
    monitoring: MonitoringSettingsView,
    alerts: AlertsSettingsView,
    collectors: CollectorsSettingsView,
    dashboard: DashboardSettingsView,
    telegram: TelegramSettingsView,
    feed_state: Option<FeedState>,
    warnings: Vec<String>,
}

#[derive(Serialize)]
struct MonitoringSettingsView {
    continuous: bool,
    full_scan_interval_minutes: u32,
    startup_scan: bool,
    port_inventory_interval_seconds: u32,
    process_inventory_interval_seconds: u32,
}

#[derive(Serialize)]
struct AlertsSettingsView {
    minimum_severity: Severity,
    deduplicate: bool,
    reminder_interval_hours: u32,
    send_hourly_summary: bool,
    send_empty_hourly_summary: bool,
}

#[derive(Serialize)]
struct CollectorsSettingsView {
    network: bool,
    listening_ports: bool,
    processes: bool,
    firewall: bool,
    authentication_events: bool,
    software_inventory: bool,
    vulnerability_matching: bool,
}

#[derive(Serialize)]
struct DashboardSettingsView {
    enabled: bool,
    bind: String,
    read_only: bool,
}

#[derive(Serialize)]
struct TelegramSettingsView {
    enabled: bool,
    bot_token_present: bool,
    chat_id_present: bool,
    bot_token: &'static str,
    chat_id: &'static str,
}

fn build_settings(
    store: &Store,
    config: &Config,
    secrets: &TelegramSecrets,
) -> Result<SettingsView, StorageError> {
    let feed_state = store.feed_state()?;
    let health = store.health()?;
    let outbox = store.outbox_counts()?;
    let latest_scan = store.latest_scan()?;
    let collector_runs = match &latest_scan {
        Some(scan) => store.collector_runs(scan.id)?,
        None => Vec::new(),
    };
    let warnings = coverage_warnings(
        Utc::now(),
        config,
        secrets,
        health.as_ref(),
        latest_scan.as_ref(),
        &collector_runs,
        feed_state.as_ref(),
        &outbox,
    );
    Ok(SettingsView {
        version: env!("CARGO_PKG_VERSION"),
        device_name: config.general.device_name.clone(),
        timezone: config.general.timezone.clone(),
        database_path: config.general.database_path.display().to_string(),
        data_retention_days: config.general.data_retention_days,
        monitoring: MonitoringSettingsView {
            continuous: config.monitoring.continuous,
            full_scan_interval_minutes: config.monitoring.full_scan_interval_minutes,
            startup_scan: config.monitoring.startup_scan,
            port_inventory_interval_seconds: config.monitoring.port_inventory_interval_seconds,
            process_inventory_interval_seconds: config
                .monitoring
                .process_inventory_interval_seconds,
        },
        alerts: AlertsSettingsView {
            minimum_severity: config.alerts.minimum_severity,
            deduplicate: config.alerts.deduplicate,
            reminder_interval_hours: config.alerts.reminder_interval_hours,
            send_hourly_summary: config.alerts.send_hourly_summary,
            send_empty_hourly_summary: config.alerts.send_empty_hourly_summary,
        },
        collectors: CollectorsSettingsView {
            network: config.collectors.network,
            listening_ports: config.collectors.listening_ports,
            processes: config.collectors.processes,
            firewall: config.collectors.firewall,
            authentication_events: config.collectors.authentication_events,
            software_inventory: config.collectors.software_inventory,
            vulnerability_matching: config.collectors.vulnerability_matching,
        },
        dashboard: DashboardSettingsView {
            enabled: config.dashboard.enabled,
            bind: BIND_ADDR.to_string(),
            read_only: true,
        },
        telegram: TelegramSettingsView {
            enabled: config.telegram.enabled,
            bot_token_present: secrets.bot_token_present(),
            chat_id_present: secrets.chat_id_present(),
            bot_token: if secrets.bot_token_present() {
                "present [REDACTED]"
            } else {
                "missing"
            },
            chat_id: if secrets.chat_id_present() {
                "present [REDACTED]"
            } else {
                "missing"
            },
        },
        feed_state,
        warnings,
    })
}

async fn page_settings(State(state): State<DashboardState>) -> Result<Html<String>, PageError> {
    let store = lock_or_page(&state)?;
    let settings = build_settings(&store, &state.config, &state.secrets)?;
    drop(store);
    let mut body = String::new();
    body.push_str(&warning_box(&settings.warnings));
    body.push_str("<section><h2>Read-only configuration summary</h2><p class=\"muted\">Secrets are never displayed. Presence is shown as [REDACTED] or missing.</p><table class=\"meta\">");
    let _ = write!(
        body,
        "<tr><th>Sentinel version</th><td>{}</td></tr>",
        safe(settings.version, 32)
    );
    let _ = write!(
        body,
        "<tr><th>Device label</th><td>{}</td></tr>",
        safe(&settings.device_name, 128)
    );
    let _ = write!(
        body,
        "<tr><th>Timezone</th><td>{}</td></tr>",
        safe(&settings.timezone, 32)
    );
    let _ = write!(
        body,
        "<tr><th>Database path</th><td>{}</td></tr>",
        safe(&settings.database_path, 400)
    );
    let _ = write!(
        body,
        "<tr><th>Data retention</th><td>{} day(s)</td></tr>",
        settings.data_retention_days
    );
    let _ = write!(
        body,
        "<tr><th>Monitoring</th><td>continuous: {} &middot; startup scan: {} &middot; full scan every {} min &middot; ports every {} s &middot; processes every {} s</td></tr>",
        settings.monitoring.continuous,
        settings.monitoring.startup_scan,
        settings.monitoring.full_scan_interval_minutes,
        settings.monitoring.port_inventory_interval_seconds,
        settings.monitoring.process_inventory_interval_seconds
    );
    let _ = write!(
        body,
        "<tr><th>Alerts</th><td>minimum severity: {} &middot; deduplicate: {} &middot; reminder interval: {} h &middot; hourly summary: {} &middot; empty summaries: {}</td></tr>",
        safe(settings.alerts.minimum_severity.as_str(), 16),
        settings.alerts.deduplicate,
        settings.alerts.reminder_interval_hours,
        settings.alerts.send_hourly_summary,
        settings.alerts.send_empty_hourly_summary
    );
    let _ = write!(
        body,
        "<tr><th>Collectors</th><td>network: {} &middot; listening ports: {} &middot; processes: {} &middot; firewall: {} &middot; auth events: {} &middot; software: {} &middot; vulnerability matching: {}</td></tr>",
        settings.collectors.network,
        settings.collectors.listening_ports,
        settings.collectors.processes,
        settings.collectors.firewall,
        settings.collectors.authentication_events,
        settings.collectors.software_inventory,
        settings.collectors.vulnerability_matching
    );
    let _ = write!(
        body,
        "<tr><th>Dashboard</th><td>enabled: {} &middot; bind: {} (locked) &middot; read-only: {}</td></tr>",
        settings.dashboard.enabled,
        escape_html(&settings.dashboard.bind),
        settings.dashboard.read_only
    );
    let _ = write!(
        body,
        "<tr><th>Telegram</th><td>enabled: {} &middot; bot token: {} &middot; chat ID: {}</td></tr>",
        settings.telegram.enabled, settings.telegram.bot_token, settings.telegram.chat_id
    );
    body.push_str("</table></section>");
    Ok(Html(shell(&state.config, "Settings", "settings", &body)))
}

// ---------------------------------------------------------------------------
// JSON API
// ---------------------------------------------------------------------------

async fn api_overview(State(state): State<DashboardState>) -> Result<Json<OverviewView>, ApiError> {
    let store = lock_or_api(&state)?;
    let overview = build_overview(&store, &state.config, &state.secrets, Utc::now())?;
    Ok(Json(overview))
}

#[derive(Serialize)]
struct FindingsApiResponse {
    findings: Vec<FindingRecord>,
    total: u64,
    limit: u32,
    offset: u32,
}

async fn api_findings(
    State(state): State<DashboardState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<FindingsApiResponse>, ApiError> {
    let filter = parse_filter(&params).map_err(ApiError::bad_request)?;
    let limit = filter.limit;
    let offset = filter.offset;
    let store = lock_or_api(&state)?;
    let (findings, total) = store.findings_filtered(&filter)?;
    Ok(Json(FindingsApiResponse {
        findings,
        total,
        limit,
        offset,
    }))
}

#[derive(Serialize)]
struct FindingDetailApiResponse {
    finding: FindingRecord,
    #[serde(skip_serializing_if = "Option::is_none")]
    suppression_active: Option<bool>,
    events: Vec<FindingEventRecord>,
}

async fn api_finding_detail(
    State(state): State<DashboardState>,
    AxumPath(raw_id): AxumPath<String>,
) -> Result<Json<FindingDetailApiResponse>, ApiError> {
    let finding_id = parse_id(&raw_id).ok_or_else(|| ApiError::not_found("finding not found"))?;
    let store = lock_or_api(&state)?;
    let Some(finding) = store.finding_by_id(finding_id)? else {
        return Err(ApiError::not_found("finding not found"));
    };
    let events = store.finding_events(finding.id, 100)?;
    let suppression_active = store
        .active_suppression(&finding.rule_id, &finding.entity_key, Utc::now())?
        .map(|entry| suppression_is_active(&entry, Utc::now()));
    Ok(Json(FindingDetailApiResponse {
        finding,
        suppression_active,
        events,
    }))
}

#[derive(Serialize)]
struct ScansApiResponse {
    scans: Vec<ScanRun>,
    limit: u32,
    offset: u32,
}

async fn api_scans(
    State(state): State<DashboardState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<ScansApiResponse>, ApiError> {
    let (limit, offset) = parse_pagination(&params).map_err(ApiError::bad_request)?;
    let store = lock_or_api(&state)?;
    let mut scans = store.scans(MAX_PAGE_LIMIT.max(limit))?;
    if offset > 0 {
        let skip = usize::try_from(offset).unwrap_or(usize::MAX);
        scans = scans.into_iter().skip(skip).collect();
    }
    scans.truncate(limit as usize);
    Ok(Json(ScansApiResponse {
        scans,
        limit,
        offset,
    }))
}

#[derive(Serialize)]
struct ScanDetailApiResponse {
    scan: ScanRun,
    collector_runs: Vec<CollectorRun>,
}

async fn api_scan_detail(
    State(state): State<DashboardState>,
    AxumPath(raw_id): AxumPath<String>,
) -> Result<Json<ScanDetailApiResponse>, ApiError> {
    let scan_id = parse_id(&raw_id).ok_or_else(|| ApiError::not_found("scan not found"))?;
    let store = lock_or_api(&state)?;
    let Some(scan) = store.scan_by_id(scan_id)? else {
        return Err(ApiError::not_found("scan not found"));
    };
    let collector_runs = store.collector_runs(scan.id)?;
    Ok(Json(ScanDetailApiResponse {
        scan,
        collector_runs,
    }))
}

#[derive(Serialize)]
struct NetworkApiResponse {
    observation: Option<ObservationRecord>,
}

async fn api_network(
    State(state): State<DashboardState>,
) -> Result<Json<NetworkApiResponse>, ApiError> {
    let store = lock_or_api(&state)?;
    let observation = store.latest_observation("sockets", "snapshot")?;
    Ok(Json(NetworkApiResponse { observation }))
}

#[derive(Serialize)]
struct SoftwareApiResponse {
    observation: Option<ObservationRecord>,
    feed_state: Option<FeedState>,
    vulnerability_findings: Vec<FindingRecord>,
}

async fn api_software(
    State(state): State<DashboardState>,
) -> Result<Json<SoftwareApiResponse>, ApiError> {
    let store = lock_or_api(&state)?;
    let observation = store.latest_observation("software", "snapshot")?;
    let feed_state = store.feed_state()?;
    let vulnerability_findings = software_vulnerability_findings(&store)?;
    Ok(Json(SoftwareApiResponse {
        observation,
        feed_state,
        vulnerability_findings,
    }))
}

#[derive(Serialize)]
struct NotificationJobView {
    id: i64,
    kind: String,
    finding_id: Option<i64>,
    scan_id: Option<i64>,
    event_type: Option<String>,
    message_text: String,
    attachment_filename: String,
    status: String,
    attempts: u32,
    max_attempts: u32,
    next_attempt_at: DateTime<Utc>,
    last_error: Option<String>,
    created_at: DateTime<Utc>,
    delivered_at: Option<DateTime<Utc>>,
}

impl From<&OutboxJob> for NotificationJobView {
    fn from(job: &OutboxJob) -> Self {
        Self {
            id: job.id,
            kind: job.kind.clone(),
            finding_id: job.finding_id,
            scan_id: job.scan_id,
            event_type: job.event_type.clone(),
            message_text: redact_urls(&job.message_text),
            attachment_filename: job.attachment_filename.clone(),
            status: job.status.clone(),
            attempts: job.attempts,
            max_attempts: job.max_attempts,
            next_attempt_at: job.next_attempt_at,
            last_error: job.last_error.as_deref().map(redact_urls),
            created_at: job.created_at,
            delivered_at: job.delivered_at,
        }
    }
}

#[derive(Serialize)]
struct NotificationsApiResponse {
    counts: OutboxCounts,
    jobs: Vec<NotificationJobView>,
    limit: u32,
    offset: u32,
}

async fn api_notifications(
    State(state): State<DashboardState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<NotificationsApiResponse>, ApiError> {
    let (limit, offset) = parse_pagination(&params).map_err(ApiError::bad_request)?;
    let store = lock_or_api(&state)?;
    let counts = store.outbox_counts()?;
    let all_jobs = store.outbox_jobs(MAX_PAGE_LIMIT)?;
    let jobs: Vec<NotificationJobView> = all_jobs
        .iter()
        .skip(offset as usize)
        .take(limit as usize)
        .map(NotificationJobView::from)
        .collect();
    Ok(Json(NotificationsApiResponse {
        counts,
        jobs,
        limit,
        offset,
    }))
}

async fn api_settings(State(state): State<DashboardState>) -> Result<Json<SettingsView>, ApiError> {
    let store = lock_or_api(&state)?;
    let settings = build_settings(&store, &state.config, &state.secrets)?;
    Ok(Json(settings))
}

// ---------------------------------------------------------------------------
// Styles and helpers
// ---------------------------------------------------------------------------

const DASHBOARD_CSS: &str = r#"
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; line-height: 1.5; color: #16212b; background: #f4f6f8; }
header { background: #0f2740; color: #ffffff; padding: 16px; }
header .wrap, main { max-width: 1150px; margin: 0 auto; }
header h1 { margin: 0 0 4px 0; font-size: 1.4rem; letter-spacing: 0.02em; }
header p { margin: 0 0 8px 0; color: #d7e5f3; font-size: 0.9rem; }
nav { display: flex; flex-wrap: wrap; gap: 6px; }
.nav-link { color: #d7e5f3; text-decoration: none; padding: 4px 10px; border-radius: 6px; border: 1px solid #2c4a66; }
.nav-link.active { background: #ffffff; color: #0f2740; font-weight: 600; }
main { padding: 14px; }
section { background: #ffffff; border: 1px solid #d5dde5; border-radius: 8px; padding: 14px 16px; margin: 0 0 14px 0; }
h2 { font-size: 1.1rem; margin: 0 0 10px 0; color: #0f2740; }
table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
th, td { text-align: left; vertical-align: top; padding: 6px 8px; border-bottom: 1px solid #e3e8ee; word-break: break-word; }
th { background: #eef3f7; color: #16212b; font-weight: 600; }
.meta th { width: 26%; }
.badge { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 0.76rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.03em; }
.sev-critical { background: #7a0b0b; color: #ffffff; }
.sev-high, .bad { background: #b3261e; color: #ffffff; }
.sev-medium, .warn-badge { background: #8a4b00; color: #ffffff; }
.sev-low { background: #1e5b8f; color: #ffffff; }
.sev-info, .muted-badge { background: #3d4b59; color: #ffffff; }
.ok { background: #0b5d2e; color: #ffffff; }
.warning { background: #fff4d6; border: 1px solid #d9a400; color: #3d2a00; border-radius: 6px; padding: 10px 12px; margin: 0 0 14px 0; }
.warning ul { margin: 6px 0 0 18px; padding: 0; }
.cards { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 8px; }
.card { min-width: 110px; padding: 10px 14px; border-radius: 8px; border: 1px solid #d5dde5; background: #f8fafc; }
.card .count { font-size: 1.5rem; font-weight: 700; }
.card.critical { border-left: 5px solid #7a0b0b; }
.card.high { border-left: 5px solid #b3261e; }
.card.medium { border-left: 5px solid #8a4b00; }
.card.low { border-left: 5px solid #1e5b8f; }
.card.info { border-left: 5px solid #3d4b59; }
.filters { display: flex; flex-wrap: wrap; gap: 10px; align-items: flex-end; margin-bottom: 12px; }
.filters label { display: flex; flex-direction: column; font-size: 0.82rem; color: #3d4b59; }
.filters input, .filters select, .filters button { font: inherit; padding: 5px 8px; }
.muted { color: #51606e; font-size: 0.84rem; }
a { color: #0b4f8a; }
.evidence { padding-left: 18px; }
code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.86rem; }
footer { color: #3d4b59; font-size: 0.84rem; padding: 8px 4px 24px 4px; }
@media (max-width: 700px) { table, thead, tbody, th, td, tr { display: block; } thead { display: none; } td { border: none; padding: 3px 0; } tr { border-bottom: 1px solid #d5dde5; padding: 6px 0; } .meta th { width: auto; } }
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddrV6};
    use std::time::Duration;

    use chrono::TimeZone;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use crate::model::{Confidence, EvidenceItem, FindingDraft, Platform, ScanKind, ScanRunStatus};
    use crate::storage::ApplyRequest;

    fn fixed_time() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).single().unwrap()
    }

    fn test_config() -> Config {
        let mut config = Config::default();
        config.general.timezone = "utc".to_owned();
        config.telegram.enabled = true;
        config
    }

    fn secrets() -> TelegramSecrets {
        TelegramSecrets::from_lookup(|key| match key {
            crate::security::ENV_TELEGRAM_BOT_TOKEN => {
                Some("999:DASHBOARD-SECRET-TOKEN".to_owned())
            }
            crate::security::ENV_TELEGRAM_CHAT_ID => Some("-100-DASHBOARD-CHAT".to_owned()),
            _ => None,
        })
    }

    fn draft(rule: &str, entity: &str, title: &str, summary: &str) -> FindingDraft {
        FindingDraft {
            rule_id: rule.to_owned(),
            title: title.to_owned(),
            summary: summary.to_owned(),
            severity: Severity::High,
            confidence: Confidence::High,
            source: "listening_ports".to_owned(),
            entity_key: entity.to_owned(),
            correlation_key: format!("socket:{entity}"),
            evidence: vec![EvidenceItem::new(
                "process_name",
                "<img src=x onerror=alert(1)>",
            )],
            remediation: vec!["Review the listener https://evil.example/path".to_owned()],
        }
    }

    fn seed_store(findings: &[FindingDraft], coverage: ScanRunStatus) -> Store {
        let mut store = Store::open_in_memory().expect("store");
        let now = fixed_time();
        let scan_id = store
            .start_scan(
                ScanKind::Manual,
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
        let (total, success) = match coverage {
            ScanRunStatus::Success => (1, 1),
            _ => (2, 1),
        };
        store
            .finish_scan(
                scan_id,
                now,
                coverage,
                total,
                success,
                Some("Windows 11 Pro"),
                Some("24H2"),
                "test coverage",
            )
            .expect("finish scan");
        let rules: std::collections::BTreeSet<String> =
            findings.iter().map(|item| item.rule_id.clone()).collect();
        store
            .apply_detections(
                ApplyRequest {
                    scan_id,
                    now,
                    drafts: findings,
                    resolvable_rules: &rules,
                    alert_min_severity: Severity::Medium,
                    notifications_enabled: false,
                    deduplicate: true,
                    coverage_complete: coverage == ScanRunStatus::Success,
                    coverage_warning: "incomplete",
                },
                |_| None,
            )
            .expect("apply");
        store
            .start_health(now, "running", Some("test heartbeat"))
            .expect("health");
        store
    }

    async fn spawn_dashboard(state: DashboardState) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = tokio::spawn(async move {
            let _ = serve(listener, state).await;
        });
        (addr, handle)
    }

    async fn http_get(addr: SocketAddr, path: &str, host: Option<&str>) -> (u16, String, String) {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let host = host
            .map(str::to_owned)
            .unwrap_or_else(|| format!("127.0.0.1:{}", addr.port()));
        let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut buffer = Vec::new();
        stream.read_to_end(&mut buffer).await.expect("read");
        let text = String::from_utf8_lossy(&buffer).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_ascii_lowercase(), body.to_owned())
    }

    #[test]
    fn bind_address_is_exactly_loopback_8787() {
        assert_eq!(BIND_ADDR, SocketAddr::from(([127, 0, 0, 1], 8787)));
        assert!(BIND_ADDR.ip().is_loopback());
        assert_eq!(BIND_ADDR.port(), 8787);
        assert!(ensure_loopback(BIND_ADDR).is_ok());
    }

    #[test]
    fn only_exact_ipv4_loopback_is_accepted() {
        assert!(ensure_loopback(SocketAddr::from(([127, 0, 0, 1], 8787))).is_ok());
        for addr in [
            SocketAddr::from(([0, 0, 0, 0], 8787)),
            SocketAddr::from(([192, 168, 1, 10], 8787)),
            SocketAddr::from(([10, 0, 0, 5], 8787)),
            SocketAddr::from(([203, 0, 113, 7], 8787)),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 8787),
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8787, 0, 0)),
        ] {
            assert!(ensure_loopback(addr).is_err(), "{addr} must be rejected");
        }
    }

    #[test]
    fn dashboard_reports_implemented_status() {
        assert_eq!(status(), CollectorStatus::Success);
    }

    #[test]
    fn query_limits_are_clamped_and_invalid_values_rejected() {
        let mut params = HashMap::new();
        params.insert("limit".to_owned(), "99999".to_owned());
        params.insert("offset".to_owned(), "999999999".to_owned());
        let (limit, offset) = parse_pagination(&params).expect("valid clamping");
        assert_eq!(limit, MAX_PAGE_LIMIT);
        assert_eq!(offset, MAX_PAGE_OFFSET);

        params.insert("limit".to_owned(), "0".to_owned());
        let (limit, _) = parse_pagination(&params).expect("small values clamp");
        assert_eq!(limit, 1);

        params.insert("limit".to_owned(), "abc".to_owned());
        assert!(parse_pagination(&params).is_err());

        let mut bad = HashMap::new();
        bad.insert("severity".to_owned(), "bogus".to_owned());
        assert!(parse_filter(&bad).is_err());
        bad.insert("severity".to_owned(), "high".to_owned());
        bad.insert("status".to_owned(), "nonsense".to_owned());
        assert!(parse_filter(&bad).is_err());
        bad.remove("status");
        bad.insert("from".to_owned(), "not-a-date".to_owned());
        assert!(parse_filter(&bad).is_err());
    }

    #[tokio::test]
    async fn serve_rejects_non_loopback_listener() {
        let listener = TcpListener::bind("0.0.0.0:0").await.expect("bind all");
        let state = DashboardState::new(
            Arc::new(Mutex::new(Store::open_in_memory().expect("store"))),
            test_config(),
            TelegramSecrets::default(),
        );
        let err = serve(listener, state).await.expect_err("must reject");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn pages_escape_hostile_content_redact_urls_and_add_security_headers() {
        let drafts = vec![draft(
            "NET-002",
            "tcp|0.0.0.0:8080",
            "<script>alert('pwn')</script>",
            "Listener https://evil.example/path on <b>all</b> interfaces",
        )];
        let state = DashboardState::new(
            Arc::new(Mutex::new(seed_store(&drafts, ScanRunStatus::Partial))),
            test_config(),
            secrets(),
        );
        let (addr, handle) = spawn_dashboard(state).await;

        let (status, headers, body) = http_get(addr, "/", None).await;
        assert_eq!(status, 200);
        assert!(headers.contains("content-security-policy"));
        assert!(headers.contains("x-content-type-options: nosniff"));
        assert!(headers.contains("x-frame-options: deny"));
        assert!(headers.contains("referrer-policy: no-referrer"));
        assert!(headers.contains("cache-control: no-store"));
        assert!(!headers.contains("access-control-allow-origin"));
        assert!(body.contains("Incomplete coverage"));
        assert!(body.contains("Absence of findings is not proof of a clean host"));
        assert!(!body.contains("<script"));

        let (status, _, body) = http_get(addr, "/findings/1", None).await;
        assert_eq!(status, 200);
        assert!(!body.contains("<script>alert"));
        assert!(body.contains("&lt;script&gt;alert(&#39;pwn&#39;)&lt;/script&gt;"));
        assert!(!body.contains("<img src=x"));
        assert!(body.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(!body.contains("https://evil.example"));
        assert!(body.contains("[link omitted]"));

        let (status, _, body) = http_get(addr, "/findings", None).await;
        assert_eq!(status, 200);
        assert!(!body.contains("<script>alert"));
        assert!(body.contains("&lt;script&gt;alert(&#39;pwn&#39;)&lt;/script&gt;"));

        handle.abort();
    }

    #[tokio::test]
    async fn host_header_and_methods_are_restricted() {
        let state = DashboardState::new(
            Arc::new(Mutex::new(seed_store(&[], ScanRunStatus::Success))),
            test_config(),
            secrets(),
        );
        let (addr, handle) = spawn_dashboard(state).await;

        let (status, _, _) = http_get(addr, "/", Some("evil.example")).await;
        assert_eq!(status, 400);
        let (status, _, _) = http_get(addr, "/", Some(&format!("127.0.0.1:{}", addr.port()))).await;
        assert_eq!(status, 200);
        let (status, _, _) = http_get(addr, "/", Some(&format!("localhost:{}", addr.port()))).await;
        assert_eq!(status, 200);

        // State-changing methods are not routed.
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let request = format!(
            "POST /api/findings HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            addr.port()
        );
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut buffer = Vec::new();
        stream.read_to_end(&mut buffer).await.expect("read");
        let text = String::from_utf8_lossy(&buffer);
        assert!(text.starts_with("HTTP/1.1 405"), "got: {text}");

        handle.abort();
    }

    #[tokio::test]
    async fn api_findings_paginates_filters_and_bounds_limits() {
        let drafts = vec![
            draft("NET-001", "tcp|127.0.0.1:1001", "one", "summary one"),
            draft("NET-002", "tcp|0.0.0.0:1002", "two", "summary two"),
            draft("FW-001", "firewall|public", "three", "summary three"),
        ];
        let state = DashboardState::new(
            Arc::new(Mutex::new(seed_store(&drafts, ScanRunStatus::Success))),
            test_config(),
            secrets(),
        );
        let (addr, handle) = spawn_dashboard(state).await;

        let (status, headers, body) = http_get(addr, "/api/findings?limit=2&offset=1", None).await;
        assert_eq!(status, 200);
        assert!(headers.contains("application/json"));
        let parsed: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(parsed["findings"].as_array().map(Vec::len), Some(2));
        assert_eq!(parsed["total"], 3);
        assert_eq!(parsed["limit"], 2);
        assert_eq!(parsed["offset"], 1);

        let (status, _, body) = http_get(addr, "/api/findings?limit=99999", None).await;
        assert_eq!(status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(parsed["limit"], MAX_PAGE_LIMIT);

        let (status, _, body) =
            http_get(addr, "/api/findings?severity=high&rule=NET-002", None).await;
        assert_eq!(status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(parsed["total"], 1);
        assert_eq!(parsed["findings"][0]["rule_id"], "NET-002");

        let (status, _, _) = http_get(addr, "/api/findings?severity=bogus", None).await;
        assert_eq!(status, 400);
        let (status, _, _) = http_get(addr, "/api/findings?limit=not-a-number", None).await;
        assert_eq!(status, 400);
        let (status, _, _) = http_get(addr, "/api/findings/999", None).await;
        assert_eq!(status, 404);

        handle.abort();
    }

    #[tokio::test]
    async fn empty_database_and_stale_health_show_explicit_warnings() {
        let state = DashboardState::new(
            Arc::new(Mutex::new(Store::open_in_memory().expect("store"))),
            test_config(),
            secrets(),
        );
        let (addr, handle) = spawn_dashboard(state).await;
        let (status, _, body) = http_get(addr, "/api/overview", None).await;
        assert_eq!(status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&body).expect("json");
        let warnings = parsed["warnings"].as_array().expect("warnings");
        assert!(warnings.iter().any(|value| {
            value
                .as_str()
                .is_some_and(|text| text.contains("No scan is recorded"))
        }));
        assert!(
            warnings
                .iter()
                .any(|value| value.as_str().is_some_and(|text| text
                    .contains("absence of findings is not proof of a clean host")
                    || text.contains("Absence of findings is not proof of a clean host")))
        );
        handle.abort();

        let store = seed_store(&[], ScanRunStatus::Partial);
        let mut guard = store;
        let old = fixed_time();
        guard
            .heartbeat(old, "degraded", Some("collector failed"))
            .expect("heartbeat");
        let state = DashboardState::new(Arc::new(Mutex::new(guard)), test_config(), secrets());
        let (addr, handle) = spawn_dashboard(state).await;
        let (status, _, body) = http_get(addr, "/api/overview", None).await;
        assert_eq!(status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&body).expect("json");
        let warnings = parsed["warnings"].as_array().expect("warnings");
        assert!(warnings.iter().any(|value| {
            value
                .as_str()
                .is_some_and(|text| text.contains("Heartbeat is stale"))
        }));
        assert!(warnings.iter().any(|value| {
            value
                .as_str()
                .is_some_and(|text| text.contains("Agent health is degraded"))
        }));
        assert!(
            warnings
                .iter()
                .any(|value| value
                    .as_str()
                    .is_some_and(|text| text.contains("Vulnerability advisory feed")
                        || text.contains("No scan")))
        );
        handle.abort();
    }

    #[tokio::test]
    async fn notifications_and_settings_never_expose_html_or_secrets() {
        let mut store = seed_store(&[], ScanRunStatus::Success);
        let now = Utc::now();
        store
            .enqueue_summary_outbox(
                "hourly_summary",
                Some(1),
                "Sentinel summary https://evil.example/secret-link",
                "<html><body>attachment body unique-marker</body></html>",
                "sentinel-hourly.html",
                now,
            )
            .expect("enqueue");
        let state = DashboardState::new(Arc::new(Mutex::new(store)), test_config(), secrets());
        let (addr, handle) = spawn_dashboard(state).await;

        let (status, _, body) = http_get(addr, "/api/notifications", None).await;
        assert_eq!(status, 200);
        assert!(!body.contains("attachment body unique-marker"));
        assert!(!body.contains("html_content"));
        assert!(!body.contains("https://evil.example"));
        assert!(body.contains("[link omitted]"));
        let parsed: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(parsed["counts"]["pending"], 1);

        for path in ["/settings", "/api/settings"] {
            let (status, _, body) = http_get(addr, path, None).await;
            assert_eq!(status, 200);
            assert!(body.contains("[REDACTED]"));
            assert!(!body.contains("DASHBOARD-SECRET-TOKEN"));
            assert!(!body.contains("-100-DASHBOARD-CHAT"));
            assert!(body.contains("127.0.0.1:8787"));
        }

        handle.abort();
    }

    #[tokio::test]
    async fn network_and_software_pages_render_observations_and_empty_states() {
        let mut store = seed_store(&[], ScanRunStatus::Success);
        let now = fixed_time();
        store
            .record_observation(
                Some(1),
                "sockets",
                "snapshot",
                &serde_json::json!({
                    "status": "success",
                    "count": 1,
                    "listening_count": 1,
                    "items": [{
                        "protocol": "tcp",
                        "local_address": "127.0.0.1",
                        "local_port": 8080,
                        "remote_address": null,
                        "remote_port": null,
                        "state": "listen",
                        "pid": 42,
                        "process_name": "<b>web</b>",
                        "is_listening": true
                    }]
                }),
                now,
            )
            .expect("observation");
        let state = DashboardState::new(Arc::new(Mutex::new(store)), test_config(), secrets());
        let (addr, handle) = spawn_dashboard(state).await;

        let (status, _, body) = http_get(addr, "/network", None).await;
        assert_eq!(status, 200);
        assert!(body.contains("127.0.0.1:8080"));
        assert!(body.contains("&lt;b&gt;web&lt;/b&gt;"));
        let (status, _, body) = http_get(addr, "/software", None).await;
        assert_eq!(status, 200);
        assert!(body.contains("No software observation"));
        let (status, _, body) = http_get(addr, "/scans", None).await;
        assert_eq!(status, 200);
        assert!(body.contains("listening_ports"));
        let (status, _, body) = http_get(addr, "/notifications", None).await;
        assert_eq!(status, 200);
        assert!(body.contains("No notification jobs"));
        let (status, _, _) = http_get(addr, "/findings/not-a-number", None).await;
        assert_eq!(status, 404);

        handle.abort();
        let _ = tokio::time::timeout(Duration::from_millis(10), async {}).await;
    }
}
