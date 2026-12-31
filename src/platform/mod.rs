//! Platform abstraction and native inventory adapters.
//!
//! Platform-specific code lives behind compile-time `cfg` gates:
//! - `platform::linux`: `/etc/os-release`, `/proc`, `/sys`, `getifaddrs`, dpkg status
//! - `platform::windows`: Registry, Toolhelp32, `GetAdaptersAddresses`
//!
//! Other targets receive explicit `Unsupported` results.

use crate::collectors::{HostInventoryProvider, SecurityCollector, SocketCollector};
use crate::model::{
    AuthEvent, CollectorOutput, DefenderStatus, FirewallSnapshot, InstalledSoftware,
    NetworkInterface, OsInfo, Platform, ProcessInfo, ServiceState, SocketEntry,
};

pub fn detect_platform() -> Platform {
    Platform::detect()
}

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(windows)]
pub mod windows;

/// Pure parsers for Linux telemetry file formats. Compiled on every target so
/// the parsing surface is unit-testable on any development host; the modules
/// that read `/proc` and `/var/log` stay behind the Linux cfg gate.
pub mod linuxfmt;

/// Fallback provider for targets other than Ubuntu/Linux and Windows.
///
/// Every collector returns `Unsupported` explicitly.
pub struct UnsupportedInventory;

impl crate::collectors::OsInfoCollector for UnsupportedInventory {
    fn collect_os_info(&self) -> CollectorOutput<OsInfo> {
        CollectorOutput::unsupported(
            "OS inventory is only implemented for Ubuntu Linux and Windows",
        )
    }
}

impl crate::collectors::NetworkInterfaceCollector for UnsupportedInventory {
    fn collect_network_interfaces(&self) -> CollectorOutput<Vec<NetworkInterface>> {
        CollectorOutput::unsupported(
            "network interface inventory is only implemented for Ubuntu Linux and Windows",
        )
    }
}

impl crate::collectors::ProcessCollector for UnsupportedInventory {
    fn collect_processes(&self) -> CollectorOutput<Vec<ProcessInfo>> {
        CollectorOutput::unsupported(
            "process inventory is only implemented for Ubuntu Linux and Windows",
        )
    }
}

impl crate::collectors::SoftwareCollector for UnsupportedInventory {
    fn collect_installed_software(&self) -> CollectorOutput<Vec<InstalledSoftware>> {
        CollectorOutput::unsupported(
            "software inventory is only implemented for Ubuntu Linux and Windows",
        )
    }
}

impl HostInventoryProvider for UnsupportedInventory {
    fn platform(&self) -> Platform {
        Platform::Unknown
    }
}

/// Create the host inventory provider for the compiled target OS.
#[cfg(target_os = "linux")]
pub fn host_inventory_provider() -> Box<dyn HostInventoryProvider> {
    Box::new(linux::LinuxInventory::new())
}

/// Create the host inventory provider for the compiled target OS.
#[cfg(windows)]
pub fn host_inventory_provider() -> Box<dyn HostInventoryProvider> {
    Box::new(windows::WindowsInventory::new())
}

/// Create the host inventory provider for the compiled target OS.
#[cfg(not(any(target_os = "linux", windows)))]
pub fn host_inventory_provider() -> Box<dyn HostInventoryProvider> {
    Box::new(UnsupportedInventory)
}

/// Fallback socket collector for targets where native socket inventory is not implemented.
pub struct UnsupportedSocketCollector;

impl SocketCollector for UnsupportedSocketCollector {
    fn collect_sockets(&self) -> CollectorOutput<Vec<SocketEntry>> {
        CollectorOutput::unsupported(
            "native socket inventory is implemented for Windows and Ubuntu Linux in this build; other targets report unsupported coverage",
        )
    }
}

/// Fallback security telemetry collector for targets where it is not implemented.
pub struct UnsupportedSecurityCollector;

impl SecurityCollector for UnsupportedSecurityCollector {
    fn collect_auth_events(&self) -> CollectorOutput<Vec<AuthEvent>> {
        CollectorOutput::unsupported(
            "authentication event collection is implemented for Windows and Ubuntu Linux in this build",
        )
    }

    fn collect_firewall(&self) -> CollectorOutput<FirewallSnapshot> {
        CollectorOutput::unsupported(
            "firewall telemetry collection is implemented for Windows and Ubuntu Linux in this build",
        )
    }

    fn collect_services(&self) -> CollectorOutput<Vec<ServiceState>> {
        CollectorOutput::unsupported(
            "critical service collection is implemented for Windows and Ubuntu Linux in this build",
        )
    }

    fn collect_defender(&self) -> CollectorOutput<DefenderStatus> {
        CollectorOutput::unsupported(
            "Defender status collection is implemented for Windows in this build",
        )
    }
}

/// Create the native socket collector for the compiled target OS.
#[cfg(any(target_os = "linux", windows))]
pub fn socket_collector() -> Box<dyn SocketCollector> {
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxInventory::new())
    }
    #[cfg(windows)]
    {
        Box::new(windows::WindowsInventory::new())
    }
}

/// Create the native socket collector for the compiled target OS.
#[cfg(not(any(target_os = "linux", windows)))]
pub fn socket_collector() -> Box<dyn SocketCollector> {
    Box::new(UnsupportedSocketCollector)
}

/// Create the native security telemetry collector for the compiled target OS.
#[cfg(any(target_os = "linux", windows))]
pub fn security_collector() -> Box<dyn SecurityCollector> {
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxInventory::new())
    }
    #[cfg(windows)]
    {
        Box::new(windows::WindowsInventory::new())
    }
}

/// Create the native security telemetry collector for the compiled target OS.
#[cfg(not(any(target_os = "linux", windows)))]
pub fn security_collector() -> Box<dyn SecurityCollector> {
    Box::new(UnsupportedSecurityCollector)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::CollectorStatus;

    #[test]
    fn unsupported_inventory_reports_explicit_status() {
        let inventory = UnsupportedInventory.collect_host_inventory();
        assert_eq!(inventory.platform, Platform::Unknown);
        assert_eq!(inventory.os.status, CollectorStatus::Unsupported);
        assert_eq!(
            inventory.network_interfaces.status,
            CollectorStatus::Unsupported
        );
        assert_eq!(inventory.processes.status, CollectorStatus::Unsupported);
        assert_eq!(inventory.software.status, CollectorStatus::Unsupported);
        assert!(!inventory.os.errors.is_empty());
        assert!(!inventory.is_complete());
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn host_provider_matches_compiled_platform() {
        let provider = host_inventory_provider();
        let expected = if cfg!(target_os = "linux") {
            Platform::Ubuntu
        } else {
            Platform::Windows
        };
        assert_eq!(provider.platform(), expected);
    }

    #[test]
    fn socket_and_security_collectors_honor_compiled_target() {
        let sockets = socket_collector().collect_sockets();
        let firewall = security_collector().collect_firewall();
        if cfg!(any(target_os = "linux", windows)) {
            assert_ne!(sockets.status, CollectorStatus::Unsupported);
            assert_ne!(firewall.status, CollectorStatus::Unsupported);
        } else {
            assert_eq!(sockets.status, CollectorStatus::Unsupported);
            assert_eq!(firewall.status, CollectorStatus::Unsupported);
            assert!(!sockets.errors.is_empty());
            assert!(!firewall.errors.is_empty());
        }
    }
}
