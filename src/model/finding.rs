//! Finding, evidence, lifecycle, and risk models shared by storage, detectors,
//! reports, and the dashboard.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::model::{FindingStatus, Severity};

/// Confidence that a finding's condition is actually present based on the
/// available evidence. Confidence is distinct from severity and risk score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Evidence is direct (for example a listening socket with owning process).
    High,
    /// Evidence is solid but some metadata is missing.
    Medium,
    /// Evidence is indirect or a mapping is ambiguous.
    Low,
}

impl Confidence {
    /// Lowercase wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }

    /// Lower confidence by one level (never below Low).
    pub const fn lowered(self) -> Self {
        match self {
            Self::High => Self::Medium,
            Self::Medium => Self::Low,
            Self::Low => Self::Low,
        }
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parse a confidence label stored in SQLite.
pub fn parse_confidence(value: &str) -> Confidence {
    match value {
        "high" => Confidence::High,
        "medium" => Confidence::Medium,
        _ => Confidence::Low,
    }
}

/// Parse a finding status stored in SQLite.
pub fn parse_finding_status(value: &str) -> FindingStatus {
    match value {
        "new" => FindingStatus::New,
        "open" => FindingStatus::Open,
        "resolved" => FindingStatus::Resolved,
        "suppressed" => FindingStatus::Suppressed,
        _ => FindingStatus::Open,
    }
}

/// Lowercase wire/storage name for a finding status.
pub const fn finding_status_str(status: FindingStatus) -> &'static str {
    match status {
        FindingStatus::New => "new",
        FindingStatus::Open => "open",
        FindingStatus::Resolved => "resolved",
        FindingStatus::Suppressed => "suppressed",
    }
}

impl FindingStatus {
    /// Lowercase wire/storage name.
    pub const fn as_str(self) -> &'static str {
        finding_status_str(self)
    }
}

impl FromStr for FindingStatus {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "new" => Ok(Self::New),
            "open" => Ok(Self::Open),
            "resolved" => Ok(Self::Resolved),
            "suppressed" => Ok(Self::Suppressed),
            other => Err(format!(
                "unknown finding status `{other}`; expected new, open, resolved, or suppressed"
            )),
        }
    }
}

/// Finding lifecycle event kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingEventType {
    /// First observation of the finding.
    New,
    /// Material evidence or non-increasing severity change.
    Changed,
    /// Severity increased relative to the stored finding.
    SeverityIncreased,
    /// Condition is no longer observed after a successful relevant collection.
    Resolved,
    /// A resolved or expired-suppressed finding was observed again.
    Reopened,
    /// Finding was suppressed by explicit user action.
    Suppressed,
}

impl FindingEventType {
    /// Lowercase wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Changed => "changed",
            Self::SeverityIncreased => "severity_increased",
            Self::Resolved => "resolved",
            Self::Reopened => "reopened",
            Self::Suppressed => "suppressed",
        }
    }
}

impl fmt::Display for FindingEventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One bounded evidence label/value pair attached to a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceItem {
    /// Short label (for example `bind_address`).
    pub label: String,
    /// Bounded value safe to render after HTML escaping.
    pub value: String,
}

impl EvidenceItem {
    /// Construct a bounded evidence item.
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: truncate_chars(label.into(), 64),
            value: truncate_chars(value.into(), 512),
        }
    }
}

fn truncate_chars(mut value: String, max: usize) -> String {
    if let Some((index, _)) = value.char_indices().nth(max) {
        value.truncate(index);
    }
    value
}

/// A detection candidate before persistence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingDraft {
    /// Rule identifier (for example `NET-001`).
    pub rule_id: String,
    /// Short title.
    pub title: String,
    /// Human-readable evidence summary.
    pub summary: String,
    /// Default rule severity for the current evidence.
    pub severity: Severity,
    /// Evidence confidence.
    pub confidence: Confidence,
    /// Telemetry source label.
    pub source: String,
    /// Stable identity within the rule, used for the fingerprint.
    pub entity_key: String,
    /// Stable grouping key for related findings (incident correlation).
    pub correlation_key: String,
    /// Bounded evidence items.
    pub evidence: Vec<EvidenceItem>,
    /// Suggested read-only investigation/remediation steps.
    pub remediation: Vec<String>,
}

impl FindingDraft {
    /// Deterministic finding fingerprint: SHA-256 over rule ID and entity key.
    pub fn fingerprint(&self) -> String {
        finding_fingerprint(&self.rule_id, &self.entity_key)
    }

    /// Deterministic incident identifier derived from the correlation key.
    pub fn incident_id(&self) -> String {
        incident_id_for(&self.correlation_key)
    }
}

/// Deterministic finding fingerprint.
pub fn finding_fingerprint(rule_id: &str, entity_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b"\n");
    hasher.update(entity_key.as_bytes());
    hex(&hasher.finalize())
}

/// Deterministic incident identifier (`INC-` + first 12 hex characters).
pub fn incident_id_for(correlation_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"incident\n");
    hasher.update(correlation_key.as_bytes());
    let digest = hex(&hasher.finalize());
    format!("INC-{}", &digest[..12])
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Risk score factor with an explicit point delta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskFactor {
    /// Explanation shown to the user.
    pub description: String,
    /// Points contributed (never negative in the MVP).
    pub points: i32,
}

/// Transparent risk assessment for a finding/incident.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskAssessment {
    /// Numeric score 0–100. This is not a probability of compromise.
    pub score: u8,
    /// Evidence confidence adjusted for coverage.
    pub confidence: Confidence,
    /// Contributing factors.
    pub factors: Vec<RiskFactor>,
    /// Coverage warning when telemetry was incomplete.
    pub coverage_warning: Option<String>,
}

/// Persisted finding record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingRecord {
    /// Database identifier.
    pub id: i64,
    /// Deterministic fingerprint.
    pub fingerprint: String,
    /// Rule identifier.
    pub rule_id: String,
    /// Title.
    pub title: String,
    /// Summary.
    pub summary: String,
    /// Severity.
    pub severity: Severity,
    /// Confidence.
    pub confidence: Confidence,
    /// Telemetry source.
    pub source: String,
    /// Stable entity key within the rule.
    pub entity_key: String,
    /// Lifecycle status.
    pub status: FindingStatus,
    /// First seen timestamp in UTC.
    pub first_seen: DateTime<Utc>,
    /// Last seen timestamp in UTC.
    pub last_seen: DateTime<Utc>,
    /// Resolution timestamp in UTC.
    pub resolved_at: Option<DateTime<Utc>>,
    /// Evidence summary.
    pub evidence: Vec<EvidenceItem>,
    /// Suggested investigation/remediation.
    pub remediation: Vec<String>,
    /// Numeric risk score.
    pub risk_score: u8,
    /// Risk factors.
    pub risk_factors: Vec<RiskFactor>,
    /// Risk confidence adjusted for coverage.
    pub risk_confidence: Confidence,
    /// Incident identifier.
    pub incident_id: String,
    /// Correlation key used for incident grouping.
    pub correlation_key: String,
    /// When an alert/reminder was last queued or delivered.
    pub last_notified_at: Option<DateTime<Utc>>,
    /// Active or historical suppression reason.
    pub suppression_reason: Option<String>,
    /// Suppression expiry in UTC.
    pub suppressed_until: Option<DateTime<Utc>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_and_incident_ids_are_deterministic() {
        let a = finding_fingerprint("NET-001", "tcp|0.0.0.0:8080");
        let b = finding_fingerprint("NET-001", "tcp|0.0.0.0:8080");
        let c = finding_fingerprint("NET-002", "tcp|0.0.0.0:8080");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);

        let incident = incident_id_for("socket:tcp|0.0.0.0:8080");
        assert!(incident.starts_with("INC-"));
        assert_eq!(incident.len(), 16);
        assert_eq!(incident, incident_id_for("socket:tcp|0.0.0.0:8080"));
        assert_ne!(incident, incident_id_for("socket:tcp|0.0.0.0:8081"));
    }

    #[test]
    fn evidence_is_bounded() {
        let item = EvidenceItem::new("x".repeat(100), "y".repeat(2000));
        assert_eq!(item.label.len(), 64);
        assert_eq!(item.value.len(), 512);
    }

    #[test]
    fn confidence_lowering_is_bounded() {
        assert_eq!(Confidence::High.lowered(), Confidence::Medium);
        assert_eq!(Confidence::Medium.lowered(), Confidence::Low);
        assert_eq!(Confidence::Low.lowered(), Confidence::Low);
    }
}
