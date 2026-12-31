//! Ubuntu/Linux host inventory adapters.
//!
//! Native read-only sources:
//! - OS info: `/etc/os-release` (fallback `/usr/lib/os-release`), `/proc/sys/kernel`
//! - Network interfaces: `getifaddrs` + `/sys/class/net` for MAC/MTU
//! - Processes: `/proc/<pid>/stat` and `/proc/<pid>/exe` (no command lines)
//! - Software: `/var/lib/dpkg/status` (no subprocesses or shell commands)
//!
//! All sources are readable by an unprivileged user on a standard Ubuntu
//! installation. Restricted `/proc` mounts (for example `hidepid=2`) degrade
//! to `Partial`/`PermissionRequired` or omit inaccessible executable paths.

mod network;
mod parsers;
mod processes;
mod security;
mod sockets;
mod software;

use std::fs;
use std::io;
use std::path::PathBuf;

use crate::collectors::{
    HostInventoryProvider, NetworkInterfaceCollector, OsInfoCollector, ProcessCollector,
    SecurityCollector, SocketCollector, SoftwareCollector,
};
use crate::model::{
    AuthEvent, CollectorError, CollectorOutput, DefenderStatus, FirewallSnapshot,
    InstalledSoftware, MAX_TEXT_FIELD_CHARS, NetworkInterface, OsInfo, Platform, ProcessInfo,
    ServiceState, SocketEntry, clean_optional, clean_text,
};

const DEFAULT_OS_RELEASE_PATHS: [&str; 2] = ["/etc/os-release", "/usr/lib/os-release"];
const DEFAULT_PROC_ROOT: &str = "/proc";
const DEFAULT_PROC_NET_DIR: &str = "/proc/net";
const DEFAULT_SYS_CLASS_NET: &str = "/sys/class/net";
const DEFAULT_DPKG_STATUS: &str = "/var/lib/dpkg/status";
const DEFAULT_AUTH_LOG: &str = "/var/log/auth.log";
const DEFAULT_UFW_CONF: &str = "/etc/ufw/ufw.conf";
const DEFAULT_UFW_RULES: &str = "/etc/ufw/user.rules";

/// Ubuntu/Linux host inventory provider.
#[derive(Debug, Clone)]
pub struct LinuxInventory {
    os_release_paths: Vec<PathBuf>,
    proc_root: PathBuf,
    proc_net_dir: PathBuf,
    sys_class_net: PathBuf,
    dpkg_status_path: PathBuf,
    auth_log_path: PathBuf,
    ufw_conf_path: PathBuf,
    ufw_rules_path: PathBuf,
}

impl LinuxInventory {
    /// Create a provider reading the standard Ubuntu system paths.
    pub fn new() -> Self {
        Self {
            os_release_paths: DEFAULT_OS_RELEASE_PATHS.iter().map(PathBuf::from).collect(),
            proc_root: PathBuf::from(DEFAULT_PROC_ROOT),
            proc_net_dir: PathBuf::from(DEFAULT_PROC_NET_DIR),
            sys_class_net: PathBuf::from(DEFAULT_SYS_CLASS_NET),
            dpkg_status_path: PathBuf::from(DEFAULT_DPKG_STATUS),
            auth_log_path: PathBuf::from(DEFAULT_AUTH_LOG),
            ufw_conf_path: PathBuf::from(DEFAULT_UFW_CONF),
            ufw_rules_path: PathBuf::from(DEFAULT_UFW_RULES),
        }
    }
}

impl Default for LinuxInventory {
    fn default() -> Self {
        Self::new()
    }
}

impl OsInfoCollector for LinuxInventory {
    fn collect_os_info(&self) -> CollectorOutput<OsInfo> {
        collect_os_info(self)
    }
}

impl NetworkInterfaceCollector for LinuxInventory {
    fn collect_network_interfaces(&self) -> CollectorOutput<Vec<NetworkInterface>> {
        network::collect_network_interfaces(&self.sys_class_net)
    }
}

impl ProcessCollector for LinuxInventory {
    fn collect_processes(&self) -> CollectorOutput<Vec<ProcessInfo>> {
        processes::collect_processes(&self.proc_root)
    }
}

impl SoftwareCollector for LinuxInventory {
    fn collect_installed_software(&self) -> CollectorOutput<Vec<InstalledSoftware>> {
        software::collect_installed_software(&self.dpkg_status_path)
    }
}

impl HostInventoryProvider for LinuxInventory {
    fn platform(&self) -> Platform {
        Platform::Ubuntu
    }
}

impl SocketCollector for LinuxInventory {
    fn collect_sockets(&self) -> CollectorOutput<Vec<SocketEntry>> {
        sockets::collect_sockets(&self.proc_net_dir, &self.proc_root)
    }
}

impl SecurityCollector for LinuxInventory {
    fn collect_auth_events(&self) -> CollectorOutput<Vec<AuthEvent>> {
        security::collect_auth_events(&self.auth_log_path)
    }

    fn collect_firewall(&self) -> CollectorOutput<FirewallSnapshot> {
        security::collect_firewall(&self.ufw_conf_path, &self.ufw_rules_path)
    }

    fn collect_services(&self) -> CollectorOutput<Vec<ServiceState>> {
        security::collect_services(&self.proc_root)
    }

    fn collect_defender(&self) -> CollectorOutput<DefenderStatus> {
        security::collect_defender()
    }
}

fn collect_os_info(inventory: &LinuxInventory) -> CollectorOutput<OsInfo> {
    let content = match read_os_release(&inventory.os_release_paths) {
        Ok(content) => content,
        Err(OsReleaseError::PermissionDenied { path }) => {
            return CollectorOutput::permission_required(
                "permission_required",
                format!("cannot read {}: access denied", path.display()),
            );
        }
        Err(OsReleaseError::Unreadable { path, error }) => {
            return CollectorOutput::failed(
                "os_release_unreadable",
                format!("cannot read {}: {error}", path.display()),
            );
        }
        Err(OsReleaseError::Missing { tried }) => {
            return CollectorOutput::failed(
                "os_release_missing",
                format!("os-release file not found (tried {tried} path(s))"),
            );
        }
    };

    let values = parsers::parse_os_release(&content);
    let name = clean_optional(values.get("NAME").map(String::as_str), MAX_TEXT_FIELD_CHARS)
        .or_else(|| {
            clean_optional(
                values.get("PRETTY_NAME").map(String::as_str),
                MAX_TEXT_FIELD_CHARS,
            )
        })
        .unwrap_or_else(|| "Linux".to_owned());
    let version = clean_optional(values.get("VERSION_ID").map(String::as_str), 64)
        .or_else(|| clean_optional(values.get("VERSION").map(String::as_str), 64))
        .unwrap_or_else(|| "unknown".to_owned());

    let build_source = values
        .get("BUILD_ID")
        .or_else(|| values.get("VERSION"))
        .map(String::as_str);
    let build = clean_optional(build_source, 128);

    let mut errors = Vec::new();

    let kernel = match read_trimmed(&inventory.proc_root.join("sys/kernel/osrelease")) {
        Ok(kernel) => clean_optional(Some(kernel.as_str()), 128),
        Err(err) => {
            errors.push(CollectorError::new(
                "kernel_release_unavailable",
                format!("cannot read /proc/sys/kernel/osrelease: {err}"),
            ));
            None
        }
    };

    let hostname = match read_trimmed(&inventory.proc_root.join("sys/kernel/hostname")) {
        Ok(hostname) => {
            let cleaned = clean_text(&hostname, MAX_TEXT_FIELD_CHARS);
            if cleaned.is_empty() {
                errors.push(CollectorError::new(
                    "hostname_unavailable",
                    "kernel hostname is empty",
                ));
                "unknown".to_owned()
            } else {
                cleaned
            }
        }
        Err(err) => {
            errors.push(CollectorError::new(
                "hostname_unavailable",
                format!("cannot read /proc/sys/kernel/hostname: {err}"),
            ));
            "unknown".to_owned()
        }
    };

    let info = OsInfo {
        name,
        version,
        build,
        architecture: std::env::consts::ARCH.to_owned(),
        kernel,
        hostname,
    };

    if errors.is_empty() {
        CollectorOutput::success(info)
    } else {
        CollectorOutput::partial(info, errors)
    }
}

enum OsReleaseError {
    PermissionDenied { path: PathBuf },
    Unreadable { path: PathBuf, error: io::Error },
    Missing { tried: usize },
}

fn read_os_release(paths: &[PathBuf]) -> Result<String, OsReleaseError> {
    let mut permission_denied = None;
    let mut other_error = None;

    for path in paths {
        match fs::read_to_string(path) {
            Ok(content) => return Ok(content),
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                permission_denied = Some(path.clone());
                break;
            }
            Err(err) => {
                other_error = Some((path.clone(), err));
                break;
            }
        }
    }

    if let Some(path) = permission_denied {
        Err(OsReleaseError::PermissionDenied { path })
    } else if let Some((path, error)) = other_error {
        Err(OsReleaseError::Unreadable { path, error })
    } else {
        Err(OsReleaseError::Missing { tried: paths.len() })
    }
}

fn read_trimmed(path: &std::path::Path) -> io::Result<String> {
    fs::read_to_string(path).map(|content| content.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::CollectorStatus;

    fn fixture_inventory() -> LinuxInventory {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/linux");
        LinuxInventory {
            os_release_paths: vec![
                root.join("does-not-exist-os-release"),
                root.join("os-release"),
            ],
            proc_root: root.join("proc"),
            proc_net_dir: root.join("proc").join("net"),
            sys_class_net: root.join("sys/class/net"),
            dpkg_status_path: root.join("dpkg_status"),
            auth_log_path: root.join("auth.log"),
            ufw_conf_path: root.join("ufw").join("ufw.conf"),
            ufw_rules_path: root.join("ufw").join("user.rules"),
        }
    }

    #[test]
    fn provider_reports_ubuntu_platform() {
        assert_eq!(LinuxInventory::new().platform(), Platform::Ubuntu);
    }

    #[test]
    fn os_info_reads_fixture_and_falls_back_to_second_os_release_path() {
        let inventory = fixture_inventory();
        let output = inventory.collect_os_info();
        assert_eq!(
            output.status,
            CollectorStatus::Success,
            "{:?}",
            output.errors
        );
        let info = output.data;
        assert_eq!(info.name, "Ubuntu");
        assert_eq!(info.version, "24.04");
        assert_eq!(info.build.as_deref(), Some("24.04.1 LTS (Noble Numbat)"));
        assert_eq!(info.kernel.as_deref(), Some("6.8.0-45-generic"));
        assert_eq!(info.hostname, "sentinel-test-host");
        assert_eq!(info.architecture, std::env::consts::ARCH);
    }

    #[test]
    fn os_info_missing_os_release_is_a_failure() {
        let mut inventory = fixture_inventory();
        inventory.os_release_paths = vec![
            inventory.os_release_paths[0].join("missing-a"),
            inventory.os_release_paths[0].join("missing-b"),
        ];
        let output = inventory.collect_os_info();
        assert_eq!(output.status, CollectorStatus::Failed);
        assert_eq!(output.errors[0].code, "os_release_missing");
        assert_eq!(output.data, OsInfo::default());
    }

    #[test]
    fn os_info_without_proc_kernel_files_is_partial() {
        let mut inventory = fixture_inventory();
        inventory.proc_root = inventory.proc_root.join("no-such-proc-root");
        let output = inventory.collect_os_info();
        assert_eq!(output.status, CollectorStatus::Partial);
        assert_eq!(output.data.name, "Ubuntu");
        assert_eq!(output.data.hostname, "unknown");
        assert_eq!(output.data.kernel, None);
        assert_eq!(output.errors.len(), 2);
    }

    #[test]
    fn processes_are_read_from_proc_fixture() {
        let inventory = fixture_inventory();
        let output = inventory.collect_processes();
        assert_eq!(
            output.status,
            CollectorStatus::Success,
            "{:?}",
            output.errors
        );
        let processes = output.data;
        assert_eq!(processes.len(), 2);

        let init = &processes[0];
        assert_eq!(init.pid, 1);
        assert_eq!(init.parent_pid, Some(0));
        assert_eq!(init.name, "systemd");
        assert_eq!(init.thread_count, Some(1));
        assert_eq!(init.executable, None);

        let worker = &processes[1];
        assert_eq!(worker.pid, 42);
        assert_eq!(worker.parent_pid, Some(7));
        assert_eq!(worker.name, "Web Content (tab)");
        assert_eq!(worker.thread_count, Some(5));
    }

    #[test]
    fn processes_missing_proc_root_fails_explicitly() {
        let mut inventory = fixture_inventory();
        inventory.proc_root = inventory.proc_root.join("missing-proc");
        let output = inventory.collect_processes();
        assert_eq!(output.status, CollectorStatus::Failed);
        assert!(output.data.is_empty());
        assert_eq!(output.errors[0].code, "proc_unavailable");
    }

    #[test]
    fn software_is_read_from_dpkg_fixture() {
        let inventory = fixture_inventory();
        let output = inventory.collect_installed_software();
        assert_eq!(
            output.status,
            CollectorStatus::Success,
            "{:?}",
            output.errors
        );
        let packages = output.data;
        let names: Vec<&str> = packages.iter().map(|pkg| pkg.name.as_str()).collect();
        assert_eq!(names, vec!["adduser", "base-files", "libfoo"]);

        let adduser = &packages[0];
        assert_eq!(adduser.version.as_deref(), Some("3.137ubuntu1"));
        assert_eq!(adduser.architecture.as_deref(), Some("all"));
        assert_eq!(
            adduser.publisher.as_deref(),
            Some("Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>")
        );
        assert_eq!(adduser.source, crate::model::SoftwareSource::Dpkg);

        let libfoo = &packages[2];
        assert_eq!(libfoo.version.as_deref(), Some("2:1.2.3-4ubuntu5"));
        assert_eq!(libfoo.architecture.as_deref(), Some("amd64"));
    }

    #[test]
    fn missing_dpkg_status_is_explicitly_unsupported() {
        let mut inventory = fixture_inventory();
        inventory.dpkg_status_path = inventory.dpkg_status_path.join("missing");
        let output = inventory.collect_installed_software();
        assert_eq!(output.status, CollectorStatus::Unsupported);
        assert_eq!(output.errors[0].code, "unsupported");
    }

    #[test]
    fn empty_dpkg_status_is_a_failure_not_a_clean_result() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("status");
        fs::write(&path, "").expect("write empty file");
        let mut inventory = fixture_inventory();
        inventory.dpkg_status_path = path;
        let output = inventory.collect_installed_software();
        assert_eq!(output.status, CollectorStatus::Failed);
        assert_eq!(output.errors[0].code, "dpkg_status_empty");
    }

    #[test]
    fn socket_collection_reads_all_four_fixture_tables() {
        let inventory = fixture_inventory();
        let output = inventory.collect_sockets();
        assert_eq!(
            output.status,
            CollectorStatus::Success,
            "{:?}",
            output.errors
        );
        let sockets = output.data;
        assert_eq!(sockets.len(), 6);
        let listening = SocketEntry::listening_only(sockets.clone());
        assert_eq!(listening.len(), 5);
        let loopback = sockets
            .iter()
            .find(|socket| socket.local_port == 8080 && socket.local_address.is_ipv4())
            .expect("loopback listener");
        assert_eq!(loopback.protocol.as_str(), "tcp");
        assert_eq!(loopback.state.as_str(), "listen");
        let established = sockets
            .iter()
            .find(|socket| socket.remote_address.is_some())
            .expect("established row");
        assert_eq!(established.state.as_str(), "established");
        let udp6 = sockets
            .iter()
            .find(|socket| socket.protocol.as_str() == "udp" && socket.local_address.is_ipv6())
            .expect("udp6 row");
        assert_eq!(udp6.local_port, 1900);
        assert!(udp6.is_listening);
        assert!(sockets.iter().all(|socket| socket.pid.is_none()));
    }

    #[test]
    fn missing_proc_net_dir_fails_socket_collection_explicitly() {
        let mut inventory = fixture_inventory();
        inventory.proc_net_dir = inventory.proc_net_dir.join("missing-net");
        let output = inventory.collect_sockets();
        assert_eq!(output.status, CollectorStatus::Failed);
        assert!(output.data.is_empty());
        assert_eq!(output.errors.len(), 4);
    }

    #[test]
    fn firewall_collection_uses_fixture_conf_and_rules() {
        let inventory = fixture_inventory();
        let output = inventory.collect_firewall();
        assert_eq!(
            output.status,
            CollectorStatus::Success,
            "{:?}",
            output.errors
        );
        assert_eq!(output.data.profiles.len(), 1);
        assert_eq!(output.data.profiles[0].profile.as_str(), "ufw");
        assert_eq!(output.data.profiles[0].enabled, Some(true));
        assert!(output.data.rules_complete);
        assert_eq!(output.data.rules.len(), 4);
    }

    #[test]
    fn security_collection_statuses_are_explicit() {
        let inventory = fixture_inventory();
        let auth = inventory.collect_auth_events();
        assert_eq!(auth.status, CollectorStatus::Success, "{:?}", auth.errors);
        assert_eq!(auth.data.len(), 3);

        let services = inventory.collect_services();
        assert_eq!(
            services.status,
            CollectorStatus::Success,
            "{:?}",
            services.errors
        );
        assert!(
            services
                .data
                .iter()
                .all(|state| state.state == crate::model::ServiceRunState::Unknown)
        );

        let defender = inventory.collect_defender();
        assert_eq!(defender.status, CollectorStatus::Unsupported);
        assert_eq!(defender.errors[0].code, "unsupported");
    }

    #[test]
    fn missing_ufw_paths_degrade_to_explicit_failure() {
        let mut inventory = fixture_inventory();
        inventory.ufw_conf_path = inventory.ufw_conf_path.join("missing.conf");
        inventory.ufw_rules_path = inventory.ufw_rules_path.join("missing.rules");
        let output = inventory.collect_firewall();
        assert_eq!(output.status, CollectorStatus::Failed);
        assert!(output.data.profiles.is_empty());
        assert!(!output.data.rules_complete);
        assert_eq!(output.errors.len(), 2);
    }
}
