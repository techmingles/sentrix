//! Core domain types shared across Sentinel.
//!
//! These types are stable, serializable, and platform-neutral. Storage uses
//! UTC timestamps (RFC 3339 or epoch milliseconds); local time is rendered only
//! in reports and the dashboard.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

mod finding;
mod inventory;
mod security;
mod socket;
pub use finding::*;
pub use inventory::*;
pub use security::*;
pub use socket::*;

/// Finding severity. Variant order is from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informational observation; never sent to Telegram by default.
    Info,
    /// Low-severity observation; retained locally.
    Low,
    /// Unusual or newly observed behaviour requiring investigation.
    Medium,
    /// Meaningful risk requiring prompt review.
    High,
    /// Urgent, severe exposure or verified critical vulnerability.
    Critical,
}

impl Severity {
    /// Lowercase wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Whether this severity is eligible for Telegram alerts.
    ///
    /// Locked product decision: only Medium, High, and Critical are alerted.
    pub const fn is_alertable(self) -> bool {
        matches!(self, Self::Medium | Self::High | Self::Critical)
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an unknown severity name.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("unknown severity `{0}`; expected one of: info, low, medium, high, critical")]
pub struct ParseSeverityError(pub String);

impl FromStr for Severity {
    type Err = ParseSeverityError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "info" => Ok(Self::Info),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            _ => Err(ParseSeverityError(value.to_owned())),
        }
    }
}

/// Lifecycle state of a persisted finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    /// Newly created finding awaiting review.
    New,
    /// Acknowledged or still-present finding.
    Open,
    /// Condition is no longer observed after a successful relevant collection.
    Resolved,
    /// Finding suppressed by explicit user action with reason and optional expiry.
    Suppressed,
}

/// Outcome of a single collector run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorStatus {
    /// All requested data was collected.
    Success,
    /// Some data was collected; see coverage details.
    Partial,
    /// Data source exists but requires elevated privileges.
    PermissionRequired,
    /// Data source is not available or not implemented on this platform/phase.
    Unsupported,
    /// Collector failed; prior findings must be preserved.
    Failed,
}

impl CollectorStatus {
    /// Lowercase wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Partial => "partial",
            Self::PermissionRequired => "permission_required",
            Self::Unsupported => "unsupported",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for CollectorStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Host platform targeted by Sentinel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    /// Ubuntu Linux.
    Ubuntu,
    /// Windows 10/11.
    Windows,
    /// Any other or undetected platform.
    Unknown,
}

impl Platform {
    /// Detect the compile-time target platform.
    ///
    /// Full OS name/version detection is implemented in Phase 02.
    pub fn detect() -> Self {
        if cfg!(target_os = "linux") {
            Self::Ubuntu
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::Unknown
        }
    }

    /// Lowercase wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ubuntu => "ubuntu",
            Self::Windows => "windows",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Platform {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "ubuntu" | "linux" => Ok(Self::Ubuntu),
            "windows" => Ok(Self::Windows),
            "unknown" => Ok(Self::Unknown),
            other => Err(format!("unknown platform `{other}`")),
        }
    }
}

impl FromStr for CollectorStatus {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "success" => Ok(Self::Success),
            "partial" => Ok(Self::Partial),
            "permission_required" => Ok(Self::PermissionRequired),
            "unsupported" => Ok(Self::Unsupported),
            "failed" => Ok(Self::Failed),
            other => Err(format!("unknown collector status `{other}`")),
        }
    }
}

/// Kind of scan run recorded in storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanKind {
    /// Inventory performed when the agent starts.
    Startup,
    /// Full hourly scan.
    Hourly,
    /// Operator-requested scan (`sentinel scan`).
    Manual,
    /// Lightweight continuous collector cycle.
    Continuous,
}

/// Terminal status of a scan run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanRunStatus {
    /// Every enabled collector succeeded.
    Success,
    /// At least one collector was partial, unsupported, permission-limited, or failed.
    Partial,
    /// The scan could not complete at all.
    Failed,
}

impl ScanRunStatus {
    /// Lowercase wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Partial => "partial",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for ScanRunStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ScanRunStatus {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "success" => Ok(Self::Success),
            "partial" => Ok(Self::Partial),
            "failed" => Ok(Self::Failed),
            other => Err(format!("unknown scan status `{other}`")),
        }
    }
}

impl ScanKind {
    /// Lowercase wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::Hourly => "hourly",
            Self::Manual => "manual",
            Self::Continuous => "continuous",
        }
    }
}

impl fmt::Display for ScanKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ScanKind {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "startup" => Ok(Self::Startup),
            "hourly" => Ok(Self::Hourly),
            "manual" => Ok(Self::Manual),
            "continuous" => Ok(Self::Continuous),
            other => Err(format!("unknown scan kind `{other}`")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_order_and_alertability() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);

        assert!(!Severity::Info.is_alertable());
        assert!(!Severity::Low.is_alertable());
        assert!(Severity::Medium.is_alertable());
        assert!(Severity::High.is_alertable());
        assert!(Severity::Critical.is_alertable());
    }

    #[test]
    fn severity_parse_display_and_round_trip() {
        for severity in [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ] {
            assert_eq!(severity.to_string(), severity.as_str());
            let parsed: Severity = severity.as_str().parse().expect("known severity");
            assert_eq!(parsed, severity);
            let json = serde_json::to_string(&severity).expect("serializable severity");
            assert_eq!(json, format!("\"{}\"", severity.as_str()));
        }

        assert_eq!(" HIGH ".parse::<Severity>(), Ok(Severity::High));
        let err = "urgent".parse::<Severity>().expect_err("unknown severity");
        assert!(err.to_string().contains("unknown severity `urgent`"));
    }

    #[test]
    fn enum_serde_uses_snake_case() {
        let json = serde_json::to_string(&CollectorStatus::PermissionRequired).expect("serialize");
        assert_eq!(json, "\"permission_required\"");
        let json = serde_json::to_string(&FindingStatus::New).expect("serialize");
        assert_eq!(json, "\"new\"");
        let json = serde_json::to_string(&ScanRunStatus::Partial).expect("serialize");
        assert_eq!(json, "\"partial\"");
    }

    #[test]
    fn platform_detect_matches_compiled_target() {
        let platform = Platform::detect();
        if cfg!(target_os = "linux") {
            assert_eq!(platform, Platform::Ubuntu);
        } else if cfg!(target_os = "windows") {
            assert_eq!(platform, Platform::Windows);
        } else {
            assert_eq!(platform, Platform::Unknown);
        }
        assert_eq!(platform.to_string(), platform.as_str());
    }
}
