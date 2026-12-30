//! Telemetry collectors (Phase 02: host inventory).
//!
//! Platform inventory collectors are implemented for Ubuntu and Windows in
//! `platform::linux` and `platform::windows`. Listening-port and connection
//! collectors arrive in Phase 03, and authentication/firewall/service
//! collectors in Phase 10.
//!
//! Every collector returns a [`CollectorOutput`] carrying data, coverage
//! status, and bounded errors so missing telemetry is never reported as clean.

use crate::model::{
    AuthEvent, CollectorOutput, DefenderStatus, FirewallSnapshot, HostInventory, InstalledSoftware,
    NetworkInterface, OsInfo, Platform, ProcessInfo, ServiceState, SocketEntry,
};

/// Collects operating system, build, architecture, and hostname metadata.
pub trait OsInfoCollector: Send + Sync {
    /// Collect OS information through native platform sources.
    fn collect_os_info(&self) -> CollectorOutput<OsInfo>;
}

/// Collects network interface metadata and assigned addresses.
pub trait NetworkInterfaceCollector: Send + Sync {
    /// Collect interfaces and addresses through native platform APIs.
    fn collect_network_interfaces(&self) -> CollectorOutput<Vec<NetworkInterface>>;
}

/// Collects bounded process metadata (never command-line arguments).
pub trait ProcessCollector: Send + Sync {
    /// Collect running process metadata through native platform APIs.
    fn collect_processes(&self) -> CollectorOutput<Vec<ProcessInfo>>;
}

/// Collects installed software from native package sources.
pub trait SoftwareCollector: Send + Sync {
    /// Collect installed software records from local native metadata.
    fn collect_installed_software(&self) -> CollectorOutput<Vec<InstalledSoftware>>;
}

/// Collects listening TCP/UDP endpoints and connection metadata.
pub trait SocketCollector: Send + Sync {
    /// Collect normalized socket endpoints through native platform APIs.
    fn collect_sockets(&self) -> CollectorOutput<Vec<SocketEntry>>;
}

/// Collects authentication, firewall, service, and Defender telemetry.
pub trait SecurityCollector: Send + Sync {
    /// Collect normalized authentication events.
    fn collect_auth_events(&self) -> CollectorOutput<Vec<AuthEvent>>;

    /// Collect firewall profile state and, when available, rule metadata.
    fn collect_firewall(&self) -> CollectorOutput<FirewallSnapshot>;

    /// Collect states for the critical security service allowlist.
    fn collect_services(&self) -> CollectorOutput<Vec<ServiceState>>;

    /// Collect best-effort Defender status.
    fn collect_defender(&self) -> CollectorOutput<DefenderStatus>;
}

/// Combined cross-platform host inventory interface.
pub trait HostInventoryProvider:
    OsInfoCollector + NetworkInterfaceCollector + ProcessCollector + SoftwareCollector + Send + Sync
{
    /// Platform implemented by this provider.
    fn platform(&self) -> Platform;

    /// Run all four host inventory collectors independently.
    ///
    /// A failure or permission limitation in one collector does not prevent
    /// the others from running; each result carries its own status and errors.
    fn collect_host_inventory(&self) -> HostInventory {
        HostInventory {
            collected_at: chrono::Utc::now(),
            platform: self.platform(),
            os: self.collect_os_info(),
            network_interfaces: self.collect_network_interfaces(),
            processes: self.collect_processes(),
            software: self.collect_installed_software(),
        }
    }
}
