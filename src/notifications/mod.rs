//! Telegram notification transport and outbox delivery.
//!
//! Jobs are persisted in SQLite by the scan engine before any network call.
//! Delivery uses plain text via `sendMessage` and a standalone HTML document
//! via `sendDocument`; no dashboard URL is ever included. Errors are bounded
//! and sanitized so bot tokens never appear in logs, storage, or diagnostics.

use std::io::Read;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::model::CollectorStatus;
use crate::reports::redact_urls;
use crate::security::{SecretString, TelegramSecrets};
use crate::storage::{OutboxJob, StorageError, Store};

/// Telegram Bot API base. Only the fixed HTTPS host is used.
pub const TELEGRAM_API_BASE: &str = "https://api.telegram.org";
/// TCP connect timeout for Telegram requests.
pub const TELEGRAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Overall request timeout for Telegram requests.
pub const TELEGRAM_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// Maximum response body accepted from Telegram (bytes).
pub const MAX_TELEGRAM_RESPONSE_BYTES: usize = 64 * 1024;
/// Base retry delay for transient failures (seconds).
pub const BASE_BACKOFF_SECONDS: i64 = 30;
/// Maximum retry delay (seconds).
pub const MAX_BACKOFF_SECONDS: i64 = 3600;
/// Upper bound of random jitter added to a retry delay (seconds).
pub const MAX_JITTER_SECONDS: i64 = 15;
/// Maximum characters retained for a delivery error.
pub const MAX_DELIVERY_ERROR_CHARS: usize = 300;
/// Maximum number of outbox jobs processed in one pass.
pub const MAX_JOBS_PER_PASS: u32 = 10;

/// Collection/implementation status.
pub fn status() -> CollectorStatus {
    CollectorStatus::Success
}

/// Classified delivery failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryError {
    /// Retryable failure (network, 5xx, or 429 rate limit).
    Transient {
        /// Sanitized, bounded message that never contains credentials or URLs.
        message: String,
        /// Server-requested delay from `retry_after`, when present.
        retry_after: Option<Duration>,
    },
    /// Non-retryable failure (invalid token, bad chat ID, bad request).
    Permanent {
        /// Sanitized, bounded message.
        message: String,
    },
}

impl DeliveryError {
    /// Whether this failure is retryable.
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Transient { .. })
    }

    /// Sanitized message.
    pub fn message(&self) -> &str {
        match self {
            Self::Transient { message, .. } | Self::Permanent { message } => message,
        }
    }

    /// Server-requested `retry_after`, when present.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Transient { retry_after, .. } => *retry_after,
            Self::Permanent { .. } => None,
        }
    }
}

/// Transport abstraction for Telegram delivery (mockable in tests).
pub trait TelegramTransport: Send + Sync {
    /// Send a plain-text alert message. Returns the message ID on success.
    fn send_message(
        &self,
        bot_token: &SecretString,
        chat_id: &SecretString,
        text: &str,
    ) -> Result<i64, DeliveryError>;

    /// Send a standalone HTML document attachment. Returns the message ID.
    fn send_document(
        &self,
        bot_token: &SecretString,
        chat_id: &SecretString,
        filename: &str,
        html: &str,
    ) -> Result<i64, DeliveryError>;
}

fn sanitize_delivery_error(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .take(MAX_DELIVERY_ERROR_CHARS)
        .collect();
    redact_urls(cleaned.trim())
}

/// Production Telegram transport using HTTPS with strict timeouts and limits.
#[derive(Debug, Default)]
pub struct HttpTelegramTransport;

impl HttpTelegramTransport {
    /// Create a transport.
    pub fn new() -> Self {
        Self
    }

    fn client() -> Result<reqwest::blocking::Client, DeliveryError> {
        reqwest::blocking::Client::builder()
            .connect_timeout(TELEGRAM_CONNECT_TIMEOUT)
            .timeout(TELEGRAM_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| DeliveryError::Transient {
                message: "could not initialize HTTPS client".to_owned(),
                retry_after: None,
            })
    }

    fn endpoint(token: &SecretString, method: &str) -> String {
        format!("{TELEGRAM_API_BASE}/bot{}/{method}", token.expose_secret())
    }

    fn parse_response(response: reqwest::blocking::Response) -> Result<i64, DeliveryError> {
        let status = response.status();
        if let Some(length) = response.content_length() {
            if length > MAX_TELEGRAM_RESPONSE_BYTES as u64 {
                return Err(DeliveryError::Transient {
                    message: "Telegram response exceeded the size limit".to_owned(),
                    retry_after: None,
                });
            }
        }
        let header_retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        let mut body = Vec::new();
        response
            .take((MAX_TELEGRAM_RESPONSE_BYTES as u64) + 1)
            .read_to_end(&mut body)
            .map_err(|_| DeliveryError::Transient {
                message: "Telegram response could not be read".to_owned(),
                retry_after: None,
            })?;
        if body.len() > MAX_TELEGRAM_RESPONSE_BYTES {
            return Err(DeliveryError::Transient {
                message: "Telegram response exceeded the size limit".to_owned(),
                retry_after: None,
            });
        }
        let parsed: Option<Value> = serde_json::from_slice(&body).ok();
        let ok = parsed
            .as_ref()
            .and_then(|value| value.get("ok"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if ok && status.is_success() {
            let message_id = parsed
                .as_ref()
                .and_then(|value| value.pointer("/result/message_id"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            return Ok(message_id);
        }

        let api_description = parsed
            .as_ref()
            .and_then(|value| value.get("description"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let api_retry_after = parsed
            .as_ref()
            .and_then(|value| value.pointer("/parameters/retry_after"))
            .and_then(Value::as_u64)
            .map(Duration::from_secs);
        let retry_after = api_retry_after.or(header_retry_after);
        let code = status.as_u16();
        if code == 429 || api_retry_after.is_some() {
            return Err(DeliveryError::Transient {
                message: format!("Telegram rate limited the request (HTTP {code})"),
                retry_after,
            });
        }
        if status.is_server_error() {
            return Err(DeliveryError::Transient {
                message: format!("Telegram server error (HTTP {code})"),
                retry_after,
            });
        }
        // 4xx responses are permanent, but never echo arbitrary API text that
        // might reflect request content. Use a bounded, known-safe summary.
        let hint = match api_description.trim() {
            "Unauthorized" => "invalid bot token",
            "Bad Request: chat not found" => "chat not found",
            "Forbidden: bot was blocked by the user" => "bot blocked by user",
            "Forbidden: bot is not a member of the channel chat" => {
                "bot is not a member of the chat"
            }
            "" => "request rejected",
            _ => "request rejected",
        };
        Err(DeliveryError::Permanent {
            message: format!("Telegram rejected the request (HTTP {code}: {hint})"),
        })
    }

    fn map_transport_error(err: reqwest::Error) -> DeliveryError {
        if err.is_timeout() {
            DeliveryError::Transient {
                message: "Telegram request timed out".to_owned(),
                retry_after: None,
            }
        } else if err.is_connect() {
            DeliveryError::Transient {
                message: "Telegram connection failed".to_owned(),
                retry_after: None,
            }
        } else {
            DeliveryError::Transient {
                message: "Telegram request failed".to_owned(),
                retry_after: None,
            }
        }
    }
}

impl TelegramTransport for HttpTelegramTransport {
    fn send_message(
        &self,
        bot_token: &SecretString,
        chat_id: &SecretString,
        text: &str,
    ) -> Result<i64, DeliveryError> {
        let client = Self::client()?;
        // Plain text avoids Telegram Markdown/HTML escaping pitfalls entirely.
        let url = Self::endpoint(bot_token, "sendMessage");
        let response = client
            .post(url)
            .timeout(TELEGRAM_REQUEST_TIMEOUT)
            .form(&[
                ("chat_id", chat_id.expose_secret()),
                ("text", text),
                ("disable_web_page_preview", "true"),
            ])
            .send()
            .map_err(Self::map_transport_error)?;
        Self::parse_response(response)
    }

    fn send_document(
        &self,
        bot_token: &SecretString,
        chat_id: &SecretString,
        filename: &str,
        html: &str,
    ) -> Result<i64, DeliveryError> {
        let client = Self::client()?;
        let url = Self::endpoint(bot_token, "sendDocument");
        let part = reqwest::blocking::multipart::Part::bytes(html.as_bytes().to_vec())
            .file_name(filename.to_owned())
            .mime_str("text/html")
            .map_err(|_| DeliveryError::Permanent {
                message: "invalid attachment metadata".to_owned(),
            })?;
        let form = reqwest::blocking::multipart::Form::new()
            .text("chat_id", chat_id.expose_secret().to_owned())
            .part("document", part);
        let response = client
            .post(url)
            .timeout(TELEGRAM_REQUEST_TIMEOUT)
            .multipart(form)
            .send()
            .map_err(Self::map_transport_error)?;
        Self::parse_response(response)
    }
}

/// Compute the delay before the next attempt for a job that failed at `now`.
///
/// Uses exponential backoff capped at [`MAX_BACKOFF_SECONDS`] plus bounded,
/// deterministic jitter derived from the job ID and attempt count. When the
/// server supplied `retry_after`, that value (capped at one hour) is honored
/// as a minimum.
pub fn retry_delay(job: &OutboxJob, now: DateTime<Utc>, retry_after: Option<Duration>) -> Duration {
    let attempt = job.attempts;
    let exponent = attempt.min(10);
    let base = BASE_BACKOFF_SECONDS
        .saturating_mul(1i64 << exponent.min(7))
        .min(MAX_BACKOFF_SECONDS);
    let jitter = deterministic_jitter(job.id, attempt, now, MAX_JITTER_SECONDS);
    let mut seconds = base.saturating_add(jitter).min(MAX_BACKOFF_SECONDS);
    if let Some(retry_after) = retry_after {
        // The server-requested delay is authoritative, bounded to one hour.
        seconds = i64::try_from(retry_after.as_secs())
            .unwrap_or(MAX_BACKOFF_SECONDS)
            .clamp(1, MAX_BACKOFF_SECONDS);
    }
    Duration::from_secs(seconds.max(1) as u64)
}

fn deterministic_jitter(job_id: i64, attempt: u32, now: DateTime<Utc>, span: i64) -> i64 {
    if span <= 0 {
        return 0;
    }
    let mut hasher = Sha256::new();
    hasher.update(job_id.to_le_bytes());
    hasher.update(attempt.to_le_bytes());
    hasher.update(now.timestamp_millis().to_le_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    let value = u64::from_le_bytes(bytes) % (span as u64 + 1);
    value as i64
}

/// Summary of one outbox processing pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutboxPassSummary {
    /// Jobs found due for delivery.
    pub due: usize,
    /// Jobs marked delivered in this pass.
    pub delivered: usize,
    /// Jobs rescheduled for retry.
    pub retried: usize,
    /// Jobs permanently failed.
    pub failed: usize,
}

/// Whether Telegram delivery is enabled and both credentials are present.
pub fn delivery_ready(enabled: bool, secrets: &TelegramSecrets) -> bool {
    enabled && secrets.is_complete()
}

/// Deliver one outbox job through the transport and update its stored state.
///
/// A job is marked delivered only after both the text message and the HTML
/// attachment are accepted. Message text is passed through URL redaction
/// immediately before transmission as defense in depth.
pub fn deliver_job<T: TelegramTransport + ?Sized>(
    store: &mut Store,
    transport: &T,
    secrets: &TelegramSecrets,
    job: &OutboxJob,
    now: DateTime<Utc>,
) -> Result<&'static str, StorageError> {
    let (Some(bot_token), Some(chat_id)) = (&secrets.bot_token, &secrets.chat_id) else {
        let status = store.record_outbox_failure(
            job.id,
            now,
            "Telegram credentials are not configured",
            true,
        )?;
        return Ok(if status == "failed" {
            "failed"
        } else {
            "retried"
        });
    };

    let text = redact_urls(&job.message_text);
    let result = deliver_payload(transport, bot_token, chat_id, &text, job);
    match result {
        Ok(()) => {
            store.mark_outbox_delivered(job.id, now)?;
            Ok("delivered")
        }
        Err(error) => {
            // Add 1 ms so millisecond-truncated storage timestamps still never
            // land before the requested retry instant.
            let next =
                now + chrono::Duration::seconds(
                    retry_delay(job, now, error.retry_after()).as_secs() as i64,
                ) + chrono::Duration::milliseconds(1);
            let permanent = !error.is_transient();
            let sanitized = sanitize_delivery_error(error.message());
            let status = store.record_outbox_failure(job.id, next, &sanitized, permanent)?;
            Ok(if status == "failed" {
                "failed"
            } else {
                "retried"
            })
        }
    }
}

fn deliver_payload<T: TelegramTransport + ?Sized>(
    transport: &T,
    bot_token: &SecretString,
    chat_id: &SecretString,
    text: &str,
    job: &OutboxJob,
) -> Result<(), DeliveryError> {
    // Defense in depth: the standalone HTML report must not embed the local
    // dashboard address, and the attachment filename must stay single-segment.
    if job.html_content.contains("127.0.0.1:8787") || job.html_content.contains("localhost:8787") {
        return Err(DeliveryError::Permanent {
            message: "attachment contained a forbidden dashboard reference".to_owned(),
        });
    }
    let filename = safe_attachment_filename(&job.attachment_filename);
    transport.send_message(bot_token, chat_id, text)?;
    transport.send_document(bot_token, chat_id, &filename, &job.html_content)?;
    Ok(())
}

fn safe_attachment_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
        .take(128)
        .collect();
    let cleaned = cleaned.trim_matches('.').to_owned();
    if cleaned.ends_with(".html") && cleaned.len() > 5 {
        cleaned
    } else {
        format!(
            "{}.html",
            if cleaned.is_empty() {
                "sentinel-report"
            } else {
                &cleaned
            }
        )
    }
}

/// Process all due outbox jobs once. Never panics on transport failures.
pub fn process_outbox<T: TelegramTransport + ?Sized>(
    store: &mut Store,
    transport: &T,
    secrets: &TelegramSecrets,
    now: DateTime<Utc>,
) -> Result<OutboxPassSummary, StorageError> {
    let jobs = store.pending_outbox(now, MAX_JOBS_PER_PASS)?;
    let mut summary = OutboxPassSummary {
        due: jobs.len(),
        ..OutboxPassSummary::default()
    };
    for job in &jobs {
        match deliver_job(store, transport, secrets, job, now)? {
            "delivered" => summary.delivered += 1,
            "failed" => summary.failed += 1,
            _ => summary.retried += 1,
        }
    }
    Ok(summary)
}

/// Parse a Telegram error payload in isolation (test/helper entry).
pub fn classify_api_response(status: u16, body: &[u8]) -> DeliveryError {
    let parsed: Option<Value> = serde_json::from_slice(body).ok();
    let description = parsed
        .as_ref()
        .and_then(|value| value.get("description"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let retry_after = parsed
        .as_ref()
        .and_then(|value| value.pointer("/parameters/retry_after"))
        .and_then(Value::as_u64)
        .map(Duration::from_secs);
    if status == 429 || retry_after.is_some() {
        return DeliveryError::Transient {
            message: format!("Telegram rate limited the request (HTTP {status})"),
            retry_after,
        };
    }
    if (500..600).contains(&status) {
        return DeliveryError::Transient {
            message: format!("Telegram server error (HTTP {status})"),
            retry_after: None,
        };
    }
    let hint = match description.trim() {
        "Unauthorized" => "invalid bot token",
        "Bad Request: chat not found" => "chat not found",
        _ => "request rejected",
    };
    DeliveryError::Permanent {
        message: format!("Telegram rejected the request (HTTP {status}: {hint})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FindingDraft, Severity};
    use crate::reports::{ReportKind, report_filename};
    use crate::storage::{ApplyRequest, OutboxContent};
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    fn secrets() -> TelegramSecrets {
        TelegramSecrets::from_lookup(|key| match key {
            crate::security::ENV_TELEGRAM_BOT_TOKEN => Some("123456:SECRET-TOKEN".to_owned()),
            crate::security::ENV_TELEGRAM_CHAT_ID => Some("-1001234".to_owned()),
            _ => None,
        })
    }

    #[derive(Default)]
    struct MockTransport {
        calls: Mutex<Vec<String>>,
        fail_message: Mutex<Option<DeliveryError>>,
        fail_document: Mutex<Option<DeliveryError>>,
    }

    impl MockTransport {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl TelegramTransport for MockTransport {
        fn send_message(
            &self,
            _bot_token: &SecretString,
            _chat_id: &SecretString,
            text: &str,
        ) -> Result<i64, DeliveryError> {
            self.calls.lock().unwrap().push(format!("message:{text}"));
            if let Some(err) = self.fail_message.lock().unwrap().clone() {
                return Err(err);
            }
            Ok(1)
        }

        fn send_document(
            &self,
            _bot_token: &SecretString,
            _chat_id: &SecretString,
            filename: &str,
            html: &str,
        ) -> Result<i64, DeliveryError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("document:{filename}:{}", html.len()));
            if let Some(err) = self.fail_document.lock().unwrap().clone() {
                return Err(err);
            }
            Ok(2)
        }
    }

    fn enqueue_job(store: &mut Store, now: DateTime<Utc>) -> i64 {
        let scan_id = store
            .start_scan(
                crate::model::ScanKind::Manual,
                now,
                "full",
                "test",
                crate::model::Platform::Windows,
            )
            .unwrap();
        let draft = FindingDraft {
            rule_id: "NET-002".to_owned(),
            title: "Exposed listener".to_owned(),
            summary: "Listener bound beyond loopback".to_owned(),
            severity: Severity::High,
            confidence: crate::model::Confidence::High,
            source: "listening_ports".to_owned(),
            entity_key: "tcp|0.0.0.0:8080".to_owned(),
            correlation_key: "socket:tcp|0.0.0.0:8080".to_owned(),
            evidence: Vec::new(),
            remediation: Vec::new(),
        };
        let mut callback = |event: &crate::storage::LifecycleEvent<'_>| -> Option<OutboxContent> {
            Some(OutboxContent {
                kind: "incident".to_owned(),
                message_text: format!(
                    "Sentinel alert {} {} http://127.0.0.1:8787/findings/1",
                    event.finding.rule_id, event.finding.title
                ),
                html_content: "<!DOCTYPE html><html><body>report</body></html>".to_owned(),
                attachment_filename: report_filename(
                    ReportKind::Incident,
                    now,
                    &event.finding.incident_id,
                ),
            })
        };
        store
            .apply_detections(
                ApplyRequest {
                    scan_id,
                    now,
                    drafts: &[draft],
                    resolvable_rules: &BTreeSet::new(),
                    alert_min_severity: Severity::Medium,
                    notifications_enabled: true,
                    deduplicate: true,
                    coverage_complete: true,
                    coverage_warning: "",
                },
                &mut callback,
            )
            .unwrap();
        store.pending_outbox(now, 10).unwrap()[0].id
    }

    #[test]
    fn delivery_sends_text_then_document_and_redacts_urls() {
        let now = Utc::now();
        let mut store = Store::open_in_memory().unwrap();
        let job_id = enqueue_job(&mut store, now);
        let transport = MockTransport::default();
        let summary = process_outbox(&mut store, &transport, &secrets(), now).unwrap();
        assert_eq!(summary.delivered, 1);
        let calls = transport.calls();
        assert_eq!(calls.len(), 2);
        assert!(calls[0].starts_with("message:"));
        assert!(calls[0].contains("NET-002"));
        assert!(!calls[0].contains("127.0.0.1:8787"));
        assert!(!calls[0].contains("http://"));
        assert!(calls[1].starts_with("document:sentinel-incident-"));
        let job = store.outbox_job(job_id).unwrap().unwrap();
        assert_eq!(job.status, "delivered");
        assert!(job.delivered_at.is_some());
        assert!(job.last_error.is_none());
    }

    #[test]
    fn transient_failure_retries_with_backoff_and_retry_after() {
        let now = Utc::now();
        let mut store = Store::open_in_memory().unwrap();
        let job_id = enqueue_job(&mut store, now);
        let transport = MockTransport::default();
        *transport.fail_message.lock().unwrap() = Some(DeliveryError::Transient {
            message: "Telegram rate limited the request (HTTP 429)".to_owned(),
            retry_after: Some(Duration::from_secs(120)),
        });
        let summary = process_outbox(&mut store, &transport, &secrets(), now).unwrap();
        assert_eq!(summary.retried, 1);
        let job = store.outbox_job(job_id).unwrap().unwrap();
        assert_eq!(job.status, "pending");
        assert_eq!(job.attempts, 1);
        assert!(job.next_attempt_at >= now + chrono::Duration::seconds(120));
        assert_eq!(
            job.last_error.as_deref(),
            Some("Telegram rate limited the request (HTTP 429)")
        );
        assert!(!job.last_error.as_deref().unwrap().contains("SECRET-TOKEN"));

        // Before next_attempt_at, nothing is due.
        let early = process_outbox(
            &mut store,
            &transport,
            &secrets(),
            now + chrono::Duration::seconds(10),
        )
        .unwrap();
        assert_eq!(early.due, 0);

        // After the delay the job is delivered.
        *transport.fail_message.lock().unwrap() = None;
        let later = process_outbox(
            &mut store,
            &transport,
            &secrets(),
            job.next_attempt_at + chrono::Duration::seconds(1),
        )
        .unwrap();
        assert_eq!(later.delivered, 1);
    }

    #[test]
    fn permanent_or_exhausted_failures_are_retained_as_failed() {
        let now = Utc::now();
        let mut store = Store::open_in_memory().unwrap();
        let job_id = enqueue_job(&mut store, now);
        let transport = MockTransport::default();
        *transport.fail_message.lock().unwrap() = Some(DeliveryError::Permanent {
            message: "Telegram rejected the request (HTTP 401: invalid bot token)".to_owned(),
        });
        let summary = process_outbox(&mut store, &transport, &secrets(), now).unwrap();
        assert_eq!(summary.failed, 1);
        let job = store.outbox_job(job_id).unwrap().unwrap();
        assert_eq!(job.status, "failed");
        assert_eq!(job.attempts, 1);
        assert!(job.delivered_at.is_none());
        // Only the text call was made; the attachment was not attempted.
        assert_eq!(transport.calls().len(), 1);
    }

    #[test]
    fn document_failure_does_not_mark_delivered() {
        let now = Utc::now();
        let mut store = Store::open_in_memory().unwrap();
        let job_id = enqueue_job(&mut store, now);
        let transport = MockTransport::default();
        *transport.fail_document.lock().unwrap() = Some(DeliveryError::Transient {
            message: "Telegram request timed out".to_owned(),
            retry_after: None,
        });
        let summary = process_outbox(&mut store, &transport, &secrets(), now).unwrap();
        assert_eq!(summary.retried, 1);
        let job = store.outbox_job(job_id).unwrap().unwrap();
        assert_eq!(job.status, "pending");
        assert!(job.delivered_at.is_none());
        assert_eq!(transport.calls().len(), 2);
    }

    #[test]
    fn exhausted_attempts_become_failed() {
        let now = Utc::now();
        let mut store = Store::open_in_memory().unwrap();
        let _job_id = enqueue_job(&mut store, now);
        let transport = MockTransport::default();
        *transport.fail_message.lock().unwrap() = Some(DeliveryError::Transient {
            message: "Telegram connection failed".to_owned(),
            retry_after: None,
        });
        let mut at = now;
        let mut last = None;
        for _ in 0..5 {
            let summary = process_outbox(&mut store, &transport, &secrets(), at).unwrap();
            let job = store.pending_outbox(at, 10).unwrap();
            if summary.due == 0 {
                break;
            }
            let id = job.first().map(|job| job.id).unwrap_or(1);
            let stored = store.outbox_job(id).unwrap().unwrap();
            last = Some(stored.clone());
            at = stored.next_attempt_at + chrono::Duration::seconds(1);
        }
        let stored = store.outbox_jobs(10).unwrap().into_iter().next().unwrap();
        assert_eq!(stored.status, "failed", "last seen: {last:?}");
        assert_eq!(stored.attempts, 5);
    }

    #[test]
    fn missing_credentials_fail_permanently_without_calling_transport() {
        let now = Utc::now();
        let mut store = Store::open_in_memory().unwrap();
        let job_id = enqueue_job(&mut store, now);
        let transport = MockTransport::default();
        let empty = TelegramSecrets::default();
        let summary = process_outbox(&mut store, &transport, &empty, now).unwrap();
        assert_eq!(summary.failed, 1);
        assert!(transport.calls().is_empty());
        let job = store.outbox_job(job_id).unwrap().unwrap();
        assert_eq!(job.status, "failed");
        assert!(!job.last_error.unwrap().contains("SECRET"));
    }

    #[test]
    fn retry_delay_is_bounded_and_honors_retry_after() {
        let now = Utc::now();
        let mut job = OutboxJob {
            id: 7,
            kind: "incident".to_owned(),
            finding_id: None,
            scan_id: None,
            event_type: None,
            message_text: String::new(),
            html_content: String::new(),
            attachment_filename: "x.html".to_owned(),
            status: "pending".to_owned(),
            attempts: 0,
            max_attempts: 5,
            next_attempt_at: now,
            last_error: None,
            created_at: now,
            delivered_at: None,
        };
        let first = retry_delay(&job, now, None).as_secs();
        assert!(
            (BASE_BACKOFF_SECONDS as u64..=(BASE_BACKOFF_SECONDS as u64 + 15)).contains(&first)
        );
        job.attempts = 4;
        let later = retry_delay(&job, now, None).as_secs();
        assert!(later > first);
        assert!(later <= MAX_BACKOFF_SECONDS as u64);
        job.attempts = 100;
        assert!(retry_delay(&job, now, None).as_secs() <= MAX_BACKOFF_SECONDS as u64);
        assert_eq!(
            retry_delay(&job, now, Some(Duration::from_secs(120))).as_secs(),
            120
        );
        assert!(
            retry_delay(&job, now, Some(Duration::from_secs(999_999))).as_secs()
                <= MAX_BACKOFF_SECONDS as u64
        );
    }

    #[test]
    fn api_error_classification_is_sanitized() {
        let rate = classify_api_response(429, br#"{"ok":false,"description":"Too Many Requests: retry after 42","parameters":{"retry_after":42}}"#);
        assert!(rate.is_transient());
        assert_eq!(rate.retry_after(), Some(Duration::from_secs(42)));
        let server = classify_api_response(502, b"bad gateway");
        assert!(server.is_transient());
        let auth = classify_api_response(401, br#"{"ok":false,"description":"Unauthorized"}"#);
        assert!(!auth.is_transient());
        assert!(auth.message().contains("invalid bot token"));
        let unknown = classify_api_response(400, b"secret token 123:SECRET echoed");
        assert!(!unknown.message().contains("SECRET"));
    }

    #[test]
    fn attachment_with_dashboard_reference_is_rejected() {
        let now = Utc::now();
        let mut store = Store::open_in_memory().unwrap();
        let job_id = enqueue_job(&mut store, now);
        // Tamper the stored HTML to simulate a bug elsewhere.
        store
            .record_audit("test", "noop", "noop", &serde_json::json!({}), now)
            .unwrap();
        let job = store.outbox_job(job_id).unwrap().unwrap();
        let mut tampered = job.clone();
        tampered.html_content = "<a href=\"http://127.0.0.1:8787\">x</a>".to_owned();
        let transport = MockTransport::default();
        let outcome = deliver_job(&mut store, &transport, &secrets(), &tampered, now).unwrap();
        assert_eq!(outcome, "failed");
        assert!(transport.calls().is_empty());
    }
}
