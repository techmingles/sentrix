//! Host inventory data models returned by platform collectors.
//!
//! Every collector returns a [`CollectorOutput`] containing the data, a
//! [`CollectorStatus`], and bounded error entries. Missing telemetry is never
//! represented as an empty successful result.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::model::{CollectorStatus, Platform};

/// Maximum characters kept in general text metadata fields.
pub const MAX_TEXT_FIELD_CHARS: usize = 256;
/// Maximum characters kept in filesystem path fields.
pub const MAX_PATH_FIELD_CHARS: usize = 1024;
/// Maximum characters kept in an error summary.
pub const MAX_ERROR_SUMMARY_CHARS: usize = 300;

/// Sanitize free-text metadata: control characters become spaces, surrounding
/// whitespace is trimmed, and the result is truncated to `max_chars` chars.
pub fn clean_text(value: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(value.len().min(max_chars.saturating_mul(4)));
    for (count, ch) in value.chars().enumerate() {
        if count >= max_chars {
            break;
        }
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    out.trim().to_owned()
}

/// Clean an optional text field, treating empty results as absent.
pub fn clean_optional(value: Option<&str>, max_chars: usize) -> Option<String> {
    value
        .map(|raw| clean_text(raw, max_chars))
        .filter(|cleaned| !cleaned.is_empty())
}

/// A bounded, secret-free collector error entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorError {
    /// Stable machine-readable error code (for example `permission_required`).
    pub code: String,
    /// Short human-readable summary without secrets or sensitive payloads.
    pub summary: String,
}

impl CollectorError {
    /// Create a bounded error entry.
    pub fn new(code: impl AsRef<str>, summary: impl AsRef<str>) -> Self {
        Self {
            code: clean_text(code.as_ref(), 64),
            summary: clean_text(summary.as_ref(), MAX_ERROR_SUMMARY_CHARS),
        }
    }
}

/// Result of a single collector invocation: data plus coverage status and errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorOutput<T> {
    /// Coverage outcome for this collector.
    pub status: CollectorStatus,
    /// Collected data. May be partial or default when the status is not `Success`.
    pub data: T,
    /// Error and coverage details; empty on full success.
    pub errors: Vec<CollectorError>,
}

impl<T: Default> CollectorOutput<T> {
    /// Full success with no errors.
    pub fn success(data: T) -> Self {
        Self {
            status: CollectorStatus::Success,
            data,
            errors: Vec::new(),
        }
    }

    /// Partial data with one or more coverage errors.
    pub fn partial(data: T, errors: Vec<CollectorError>) -> Self {
        Self {
            status: CollectorStatus::Partial,
            data,
            errors,
        }
    }

    /// The source exists but requires privileges that are not available.
    pub fn permission_required(code: impl AsRef<str>, summary: impl AsRef<str>) -> Self {
        Self {
            status: CollectorStatus::PermissionRequired,
            data: T::default(),
            errors: vec![CollectorError::new(code, summary)],
        }
    }

    /// The data source is unavailable or not implemented on this platform.
    pub fn unsupported(summary: impl AsRef<str>) -> Self {
        Self {
            status: CollectorStatus::Unsupported,
            data: T::default(),
            errors: vec![CollectorError::new("unsupported", summary)],
        }
    }

    /// The collector failed and produced no usable data.
    pub fn failed(code: impl AsRef<str>, summary: impl AsRef<str>) -> Self {
        Self {
            status: CollectorStatus::Failed,
            data: T::default(),
            errors: vec![CollectorError::new(code, summary)],
        }
    }
}

/// Operating system, build, architecture, kernel, and hostname information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsInfo {
    /// OS or distribution name (for example `Ubuntu`, `Windows 11 Pro`).
    pub name: String,
    /// OS version or release (for example `24.04`, `24H2`).
    pub version: String,
    /// Optional build identifier (for example `26100.1234`).
    pub build: Option<String>,
    /// CPU architecture reported by the OS/target (for example `x86_64`).
    pub architecture: String,
    /// Optional kernel release (Linux `uname -r` equivalent).
    pub kernel: Option<String>,
    /// Hostname / device label.
    pub hostname: String,
}

impl Default for OsInfo {
    fn default() -> Self {
        Self {
            name: "unknown".to_owned(),
            version: "unknown".to_owned(),
            build: None,
            architecture: std::env::consts::ARCH.to_owned(),
            kernel: None,
            hostname: "unknown".to_owned(),
        }
    }
}

/// One IP address assigned to a network interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceAddress {
    /// IPv4 or IPv6 address.
    pub address: IpAddr,
    /// On-link prefix length when the OS provides it.
    pub prefix_length: Option<u8>,
}

/// A network interface and its assigned addresses (no traffic or packet data).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterface {
    /// Interface name (for example `eth0`, `Ethernet`).
    pub name: String,
    /// Optional adapter description/model.
    pub description: Option<String>,
    /// Lowercase colon-separated MAC address when available.
    pub mac_address: Option<String>,
    /// Assigned IP addresses.
    pub addresses: Vec<InterfaceAddress>,
    /// Whether the interface is operationally up.
    pub is_up: bool,
    /// Whether this is a loopback interface.
    pub is_loopback: bool,
    /// Interface MTU when available.
    pub mtu: Option<u32>,
}

/// Bounded process metadata. Command-line arguments and environment are never collected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// Process ID.
    pub pid: u32,
    /// Parent process ID when reported by the OS.
    pub parent_pid: Option<u32>,
    /// Executable file name or process name.
    pub name: String,
    /// Full executable path when readable by the current user.
    pub executable: Option<String>,
    /// Thread count when reported by the OS.
    pub thread_count: Option<u32>,
}

/// Native source of an installed-software record.
///
/// Variant wire names are explicit so `as_str()` and serialized output always
/// agree (the default snake_case conversion would omit the underscore before
/// the registry view digits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SoftwareSource {
    /// Debian/Ubuntu dpkg status database.
    #[serde(rename = "dpkg")]
    Dpkg,
    /// 64-bit Windows uninstall registry view.
    #[serde(rename = "windows_registry_64")]
    WindowsRegistry64,
    /// 32-bit Windows uninstall registry view.
    #[serde(rename = "windows_registry_32")]
    WindowsRegistry32,
    /// Current-user Windows uninstall registry view.
    #[serde(rename = "windows_registry_user")]
    WindowsRegistryUser,
}

impl SoftwareSource {
    /// Lowercase wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dpkg => "dpkg",
            Self::WindowsRegistry64 => "windows_registry_64",
            Self::WindowsRegistry32 => "windows_registry_32",
            Self::WindowsRegistryUser => "windows_registry_user",
        }
    }
}

/// One installed software record from a native package source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledSoftware {
    /// Package or product display name.
    pub name: String,
    /// Version string exactly as reported by the source (not normalized here).
    pub version: Option<String>,
    /// Publisher/maintainer metadata when reported by the source.
    pub publisher: Option<String>,
    /// Architecture metadata when reported by the source.
    pub architecture: Option<String>,
    /// Native source of this record.
    pub source: SoftwareSource,
}

/// Complete host inventory snapshot with per-collector coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInventory {
    /// Snapshot timestamp in UTC.
    pub collected_at: DateTime<Utc>,
    /// Detected target platform.
    pub platform: Platform,
    /// OS information collection result.
    pub os: CollectorOutput<OsInfo>,
    /// Network interface collection result.
    pub network_interfaces: CollectorOutput<Vec<NetworkInterface>>,
    /// Process inventory collection result.
    pub processes: CollectorOutput<Vec<ProcessInfo>>,
    /// Installed software collection result.
    pub software: CollectorOutput<Vec<InstalledSoftware>>,
}

impl HostInventory {
    /// Whether every collector completed with full success.
    pub fn is_complete(&self) -> bool {
        self.os.status == CollectorStatus::Success
            && self.network_interfaces.status == CollectorStatus::Success
            && self.processes.status == CollectorStatus::Success
            && self.software.status == CollectorStatus::Success
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_text_replaces_controls_and_truncates() {
        assert_eq!(clean_text("  hello\tworld\n  ", 64), "hello world");
        assert_eq!(clean_text("abcdef", 3), "abc");
        assert_eq!(clean_text("a\0b", 10), "a b");
        assert_eq!(clean_text("  trimmed  ", 64), "trimmed");
    }

    #[test]
    fn clean_optional_drops_empty_values() {
        assert_eq!(
            clean_optional(Some("  value "), 64),
            Some("value".to_owned())
        );
        assert_eq!(clean_optional(Some("   "), 64), None);
        assert_eq!(clean_optional(None, 64), None);
        assert_eq!(clean_optional(Some("\u{1}"), 64), None);
    }

    #[test]
    fn collector_error_is_bounded() {
        let error = CollectorError::new("code\nwith control", "x".repeat(1000));
        assert_eq!(error.code, "code with control");
        assert_eq!(error.summary.chars().count(), MAX_ERROR_SUMMARY_CHARS);
    }

    #[test]
    fn collector_output_constructors_set_honest_statuses() {
        let success: CollectorOutput<Vec<u32>> = CollectorOutput::success(vec![1, 2]);
        assert_eq!(success.status, CollectorStatus::Success);
        assert!(success.errors.is_empty());

        let permission: CollectorOutput<Vec<u32>> =
            CollectorOutput::permission_required("permission_required", "needs root");
        assert_eq!(permission.status, CollectorStatus::PermissionRequired);
        assert!(permission.data.is_empty());
        assert_eq!(permission.errors[0].code, "permission_required");

        let unsupported: CollectorOutput<u32> = CollectorOutput::unsupported("not on this OS");
        assert_eq!(unsupported.status, CollectorStatus::Unsupported);
        assert_eq!(unsupported.data, 0);

        let failed: CollectorOutput<u32> = CollectorOutput::failed("io_error", "read failed");
        assert_eq!(failed.status, CollectorStatus::Failed);
        assert_eq!(failed.errors[0].code, "io_error");
    }

    #[test]
    fn host_inventory_completeness_requires_all_collectors() {
        let mut inventory = HostInventory {
            collected_at: Utc::now(),
            platform: Platform::Windows,
            os: CollectorOutput::success(OsInfo::default()),
            network_interfaces: CollectorOutput::success(Vec::new()),
            processes: CollectorOutput::success(Vec::new()),
            software: CollectorOutput::success(Vec::new()),
        };
        assert!(inventory.is_complete());

        inventory.software = CollectorOutput::unsupported("not implemented");
        assert!(!inventory.is_complete());
    }

    #[test]
    fn software_source_names_are_stable() {
        for source in [
            SoftwareSource::Dpkg,
            SoftwareSource::WindowsRegistry64,
            SoftwareSource::WindowsRegistry32,
            SoftwareSource::WindowsRegistryUser,
        ] {
            let json = serde_json::to_string(&source).expect("serialize");
            assert_eq!(json, format!("\"{}\"", source.as_str()));
            let parsed: SoftwareSource = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(parsed, source);
        }
        assert_eq!(
            SoftwareSource::WindowsRegistry32.as_str(),
            "windows_registry_32"
        );
    }
}
