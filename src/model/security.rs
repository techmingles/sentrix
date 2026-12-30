//! Normalized authentication, firewall, service, and Defender telemetry models.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::model::inventory::CollectorOutput;

/// Kind of authentication event parsed from an OS audit source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthEventKind {
    /// Failed logon.
    FailedLogin,
    /// Successful logon.
    SuccessfulLogin,
    /// Account lockout.
    AccountLockout,
    /// Other parsed security event.
    Other,
}

impl AuthEventKind {
    /// Lowercase wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FailedLogin => "failed_login",
            Self::SuccessfulLogin => "successful_login",
            Self::AccountLockout => "account_lockout",
            Self::Other => "other",
        }
    }
}

/// One normalized authentication event.
///
/// Account names and source addresses are local evidence and are minimized
/// before they appear in reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthEvent {
    /// Event timestamp in UTC.
    pub timestamp: DateTime<Utc>,
    /// Native event ID (for example Windows 4625).
    pub event_id: u32,
    /// Normalized kind.
    pub kind: AuthEventKind,
    /// Log source label (for example `Security`).
    pub source: String,
    /// Account name when reported, bounded and sanitized.
    pub account: Option<String>,
    /// Source address when reported, bounded and sanitized.
    pub source_ip: Option<String>,
    /// Native logon type when reported.
    pub logon_type: Option<u32>,
    /// Short sanitized summary.
    pub summary: String,
}

/// Windows Defender Firewall profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallProfileKind {
    /// Domain profile.
    Domain,
    /// Private profile.
    Private,
    /// Public profile.
    Public,
    /// Ubuntu `ufw` host firewall (single effective profile).
    Ufw,
}

impl FirewallProfileKind {
    /// Lowercase wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Private => "private",
            Self::Public => "public",
            Self::Ufw => "ufw",
        }
    }
}

/// Enabled state for one firewall profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallProfile {
    /// Profile kind.
    pub profile: FirewallProfileKind,
    /// `Some(true)` enabled, `Some(false)` disabled, `None` unreadable.
    pub enabled: Option<bool>,
}

/// Direction of a firewall rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallRuleDirection {
    /// Inbound.
    Inbound,
    /// Outbound.
    Outbound,
}

impl FirewallRuleDirection {
    /// Lowercase wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
        }
    }
}

/// Action of a firewall rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallRuleAction {
    /// Allow traffic.
    Allow,
    /// Block traffic.
    Block,
}

impl FirewallRuleAction {
    /// Lowercase wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Block => "block",
        }
    }
}

/// Bounded firewall rule metadata (never modified by Sentinel).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRule {
    /// Stable rule name/identity.
    pub name: String,
    /// Optional display name.
    pub display_name: Option<String>,
    /// Direction.
    pub direction: FirewallRuleDirection,
    /// Action.
    pub action: FirewallRuleAction,
    /// Whether the rule is enabled.
    pub enabled: bool,
    /// Profiles the rule applies to.
    pub profiles: Vec<FirewallProfileKind>,
    /// Local port filter text when present.
    pub local_ports: Option<String>,
    /// Protocol filter text when present.
    pub protocol: Option<String>,
    /// Program path filter when present (bounded).
    pub program: Option<String>,
}

/// Firewall snapshot with profile states and, where supported, rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallSnapshot {
    /// Profile enabled states.
    pub profiles: Vec<FirewallProfile>,
    /// Rule metadata when the platform collector can enumerate it.
    pub rules: Vec<FirewallRule>,
    /// Whether rule enumeration was complete for this snapshot. When false,
    /// rules are treated as unavailable and FW-002 findings are not resolved.
    pub rules_complete: bool,
}

/// Service run state normalized across platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRunState {
    /// Service is running.
    Running,
    /// Service is stopped.
    Stopped,
    /// Service start is pending.
    StartPending,
    /// Service stop is pending.
    StopPending,
    /// Service is paused.
    Paused,
    /// Service is installed but state could not be read.
    Unknown,
    /// Service is not installed on this host.
    NotInstalled,
}

impl ServiceRunState {
    /// Lowercase wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::StartPending => "start_pending",
            Self::StopPending => "stop_pending",
            Self::Paused => "paused",
            Self::Unknown => "unknown",
            Self::NotInstalled => "not_installed",
        }
    }

    /// Map a Windows `SERVICE_STATUS_PROCESS.dwCurrentState` value.
    pub const fn from_windows(value: u32) -> Self {
        match value {
            1 => Self::Stopped,
            2 => Self::StartPending,
            3 => Self::StopPending,
            4 => Self::Running,
            5 => Self::StartPending,
            6 => Self::StartPending,
            7 => Self::Paused,
            _ => Self::Unknown,
        }
    }
}

/// State of a monitored service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceState {
    /// Stable service name (for example `MpsSvc`).
    pub name: String,
    /// Display name when available.
    pub display_name: Option<String>,
    /// Normalized state.
    pub state: ServiceRunState,
    /// Whether Sentinel treats this service as security-critical.
    pub is_critical: bool,
}

/// Read-only Windows Defender status summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefenderStatus {
    /// Antivirus enabled state when readable.
    pub antimalware_enabled: Option<bool>,
    /// Real-time protection enabled state when readable.
    pub real_time_protection_enabled: Option<bool>,
    /// Age of security intelligence in days when readable.
    pub signature_age_days: Option<u32>,
}

/// Combined authentication, firewall, service, and Defender telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecuritySnapshot {
    /// Collection timestamp in UTC.
    pub collected_at: DateTime<Utc>,
    /// Windows Security Event Log / authentication events.
    pub auth_events: CollectorOutput<Vec<AuthEvent>>,
    /// Firewall profile and rule metadata.
    pub firewall: CollectorOutput<FirewallSnapshot>,
    /// Critical service states.
    pub services: CollectorOutput<Vec<ServiceState>>,
    /// Defender status (best effort).
    pub defender: CollectorOutput<DefenderStatus>,
}

/// Security services that Sentinel monitors for SYS-001 (Windows).
pub const CRITICAL_SERVICES: &[&str] = &[
    "MpsSvc",    // Windows Defender Firewall
    "BFE",       // Base Filtering Engine
    "WinDefend", // Microsoft Defender Antivirus
    "wscsvc",    // Security Center
    "EventLog",  // Windows Event Log
];

/// Security-relevant Ubuntu services monitored for SYS-001, paired with the
/// `/proc/<pid>/comm` prefix that identifies each daemon.
pub const LINUX_CRITICAL_SERVICES: &[(&str, &str)] = &[
    ("sshd", "sshd"),
    ("cron", "cron"),
    ("systemd-journald", "systemd-journal"),
    ("polkit.service", "polkitd"),
    ("rsyslog.service", "rsyslogd"),
];

/// Mask an account name for reports while keeping enough context to correlate.
pub fn mask_account(account: &str) -> String {
    let trimmed = account.trim();
    if trimmed.is_empty() {
        return "unknown".to_owned();
    }
    if let Some((domain, _user)) = trimmed.split_once('\\') {
        return format!("{domain}\\***");
    }
    if let Some((_user, domain)) = trimmed.split_once('@') {
        return format!("***@{domain}");
    }
    "***".to_owned()
}

/// Mask an IP address for reports: keep network context, hide host bits.
pub fn mask_ip(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return "unknown".to_owned();
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                let octets = v4.octets();
                format!("{}.{}.x.x", octets[0], octets[1])
            }
            std::net::IpAddr::V6(v6) => {
                let segments = v6.segments();
                format!("{:x}:{:x}::x", segments[0], segments[1])
            }
        };
    }
    // Hostnames or composite labels are reduced to a bounded generic label.
    "source".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_service_states_map() {
        assert_eq!(ServiceRunState::from_windows(1), ServiceRunState::Stopped);
        assert_eq!(ServiceRunState::from_windows(4), ServiceRunState::Running);
        assert_eq!(ServiceRunState::from_windows(7), ServiceRunState::Paused);
        assert_eq!(ServiceRunState::from_windows(42), ServiceRunState::Unknown);
    }

    #[test]
    fn firewall_profile_kinds_have_stable_wire_names() {
        assert_eq!(FirewallProfileKind::Domain.as_str(), "domain");
        assert_eq!(FirewallProfileKind::Private.as_str(), "private");
        assert_eq!(FirewallProfileKind::Public.as_str(), "public");
        assert_eq!(FirewallProfileKind::Ufw.as_str(), "ufw");
    }

    #[test]
    fn account_and_ip_masking_minimize_personal_data() {
        assert_eq!(mask_account("CORP\\alice"), "CORP\\***");
        assert_eq!(mask_account("alice@example.com"), "***@example.com");
        assert_eq!(mask_account("alice"), "***");
        assert_eq!(mask_account("  "), "unknown");
        assert_eq!(mask_ip("192.168.1.50"), "192.168.x.x");
        assert_eq!(mask_ip("203.0.113.9"), "203.0.x.x");
        assert_eq!(mask_ip("2001:db8::1"), "2001:db8::x");
        assert_eq!(mask_ip("workstation-1"), "source");
    }
}
