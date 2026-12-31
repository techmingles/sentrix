//! Windows host inventory adapters using native Win32 APIs and the registry.
//!
//! - OS info: `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` + `GetComputerNameExW`
//! - Network interfaces: `GetAdaptersAddresses` (IP Helper)
//! - Processes: Toolhelp32 snapshot + `QueryFullProcessImageNameW` (no command lines)
//! - Software: uninstall registry keys in 64-bit, 32-bit, and current-user views
//!
//! All collectors are read-only and run without administrator privileges; any
//! source that requires elevation reports `PermissionRequired`.

mod firewall;
mod network;
mod processes;
mod security;
mod sockets;
mod software;

use std::io;

use windows_sys::Win32::System::SystemInformation::{
    ComputerNamePhysicalDnsHostname, GetComputerNameExW,
};
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};

use crate::collectors::{
    HostInventoryProvider, NetworkInterfaceCollector, OsInfoCollector, ProcessCollector,
    SecurityCollector, SocketCollector, SoftwareCollector,
};
use crate::model::{
    AuthEvent, CollectorOutput, DefenderStatus, FirewallSnapshot, InstalledSoftware,
    MAX_TEXT_FIELD_CHARS, NetworkInterface, OsInfo, Platform, ProcessInfo, ServiceState,
    SocketEntry, clean_optional, clean_text,
};

const CURRENT_VERSION_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

/// Windows host inventory provider.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsInventory;

impl WindowsInventory {
    /// Create a Windows inventory provider.
    pub fn new() -> Self {
        Self
    }
}

impl OsInfoCollector for WindowsInventory {
    fn collect_os_info(&self) -> CollectorOutput<OsInfo> {
        collect_os_info()
    }
}

impl NetworkInterfaceCollector for WindowsInventory {
    fn collect_network_interfaces(&self) -> CollectorOutput<Vec<NetworkInterface>> {
        network::collect_network_interfaces()
    }
}

impl ProcessCollector for WindowsInventory {
    fn collect_processes(&self) -> CollectorOutput<Vec<ProcessInfo>> {
        processes::collect_processes()
    }
}

impl SoftwareCollector for WindowsInventory {
    fn collect_installed_software(&self) -> CollectorOutput<Vec<InstalledSoftware>> {
        software::collect_installed_software()
    }
}

impl HostInventoryProvider for WindowsInventory {
    fn platform(&self) -> Platform {
        Platform::Windows
    }
}

impl SocketCollector for WindowsInventory {
    fn collect_sockets(&self) -> CollectorOutput<Vec<SocketEntry>> {
        sockets::collect_sockets()
    }
}

impl SecurityCollector for WindowsInventory {
    fn collect_auth_events(&self) -> CollectorOutput<Vec<AuthEvent>> {
        security::collect_auth_events()
    }

    fn collect_firewall(&self) -> CollectorOutput<FirewallSnapshot> {
        security::collect_firewall()
    }

    fn collect_services(&self) -> CollectorOutput<Vec<ServiceState>> {
        security::collect_services()
    }

    fn collect_defender(&self) -> CollectorOutput<DefenderStatus> {
        security::collect_defender()
    }
}

fn collect_os_info() -> CollectorOutput<OsInfo> {
    let key = match RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(CURRENT_VERSION_KEY, KEY_READ | KEY_WOW64_64KEY)
    {
        Ok(key) => key,
        Err(err) => return os_registry_failure(err),
    };

    let product_name: Option<String> = key.get_value("ProductName").ok();
    let display_version: Option<String> = key
        .get_value("DisplayVersion")
        .ok()
        .or_else(|| key.get_value("ReleaseId").ok());
    let build_number: Option<String> = key.get_value("CurrentBuildNumber").ok().or_else(|| {
        key.get_value::<u32, _>("CurrentBuildNumber")
            .ok()
            .map(|v| v.to_string())
    });
    let ubr: Option<u32> = key.get_value("UBR").ok();

    let build = build_number.map(|number| match ubr {
        Some(revision) => format!("{number}.{revision}"),
        None => number,
    });

    // NOTE: Windows 11 may still report a ProductName beginning with
    // "Windows 10" in this registry key; the raw value is reported as-is and
    // the real build number is included separately rather than guessing.
    let name = clean_optional(product_name.as_deref(), MAX_TEXT_FIELD_CHARS)
        .unwrap_or_else(|| "Windows".to_owned());
    let version =
        clean_optional(display_version.as_deref(), 64).unwrap_or_else(|| "unknown".to_owned());

    CollectorOutput::success(OsInfo {
        name,
        version,
        build: clean_optional(build.as_deref(), 64),
        architecture: std::env::consts::ARCH.to_owned(),
        kernel: None,
        hostname: hostname(),
    })
}

fn os_registry_failure(err: io::Error) -> CollectorOutput<OsInfo> {
    if err.kind() == io::ErrorKind::PermissionDenied {
        CollectorOutput::permission_required(
            "permission_required",
            "cannot read the Windows CurrentVersion registry key: access denied",
        )
    } else {
        CollectorOutput::failed(
            "os_info_unavailable",
            format!("cannot read the Windows CurrentVersion registry key: {err}"),
        )
    }
}

fn hostname() -> String {
    let mut buffer = [0u16; 256];
    let mut size = u32::try_from(buffer.len()).unwrap_or(0);
    // SAFETY: buffer is writable for `size` UTF-16 code units and `size`
    // points to a valid in/out length variable.
    let ok = unsafe {
        GetComputerNameExW(
            ComputerNamePhysicalDnsHostname,
            buffer.as_mut_ptr(),
            &mut size,
        )
    };
    if ok != 0 && size > 0 {
        let len = usize::try_from(size).unwrap_or(0).min(buffer.len());
        let cleaned = clean_text(
            &String::from_utf16_lossy(&buffer[..len]),
            MAX_TEXT_FIELD_CHARS,
        );
        if !cleaned.is_empty() {
            return cleaned;
        }
    }

    std::env::var("COMPUTERNAME")
        .ok()
        .map(|value| clean_text(&value, MAX_TEXT_FIELD_CHARS))
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::CollectorStatus;

    #[test]
    fn provider_reports_windows_platform() {
        assert_eq!(WindowsInventory::new().platform(), Platform::Windows);
    }

    #[test]
    fn hostname_is_not_empty() {
        assert!(!hostname().is_empty());
        assert!(hostname().chars().count() <= MAX_TEXT_FIELD_CHARS);
    }

    #[test]
    fn os_registry_failure_classifies_permission_errors() {
        let permission = os_registry_failure(io::Error::from(io::ErrorKind::PermissionDenied));
        assert_eq!(permission.status, CollectorStatus::PermissionRequired);
        assert_eq!(permission.status, CollectorStatus::PermissionRequired);

        let other = os_registry_failure(io::Error::other("boom"));
        assert_eq!(other.status, CollectorStatus::Failed);
        assert_eq!(other.errors[0].code, "os_info_unavailable");
    }
}
