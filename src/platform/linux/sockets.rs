//! Linux socket inventory from `/proc/net/{tcp,tcp6,udp,udp6}`.
//!
//! Row parsing lives in [`crate::platform::linuxfmt`] so it is unit-testable on
//! every development host. This module owns the read-only filesystem access:
//! it reads the four tables with size caps, scans `/proc/<pid>/fd` symlinks of
//! the form `socket:[<inode>]` to attribute rows to owning PIDs, and joins
//! those PIDs with the process inventory for names. Unreadable `fd`
//! directories (other users' processes under an unprivileged agent) simply
//! leave ownership unset; coverage stays successful because the socket tables
//! themselves were readable.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;

use crate::model::{CollectorError, CollectorOutput, CollectorStatus, SocketEntry};
use crate::platform::linuxfmt::{
    MAX_SOCKET_ENTRIES, MAX_TABLE_BYTES, ProcNetTable, build_socket_entries, parse_proc_net_table,
    parse_socket_link,
};

/// Maximum PIDs scanned for inode attribution.
const MAX_ATTRIBUTION_PIDS: usize = 4096;
/// Maximum file descriptors inspected per PID.
const MAX_FDS_PER_PID: usize = 1024;

pub(super) fn collect_sockets(
    proc_net_dir: &Path,
    proc_root: &Path,
) -> CollectorOutput<Vec<SocketEntry>> {
    let mut errors = Vec::new();
    let mut all_permission = true;
    let mut successful_tables = 0usize;
    let mut rows = Vec::new();
    let mut truncated = false;

    for kind in [
        ProcNetTable::Tcp,
        ProcNetTable::Tcp6,
        ProcNetTable::Udp,
        ProcNetTable::Udp6,
    ] {
        let path = proc_net_dir.join(kind.file_name());
        match read_bounded(&path) {
            Ok(content) => match parse_proc_net_table(kind, &content) {
                Ok(parsed) => {
                    successful_tables += 1;
                    if rows.len() + parsed.len() > MAX_SOCKET_ENTRIES {
                        truncated = true;
                    }
                    rows.extend(parsed);
                }
                Err(reason) => {
                    all_permission = false;
                    errors.push(CollectorError::new(
                        "socket_table_parse_failed",
                        format!("{} table could not be parsed: {reason}", kind.label()),
                    ));
                }
            },
            Err(err) => {
                if err.kind() != io::ErrorKind::PermissionDenied {
                    all_permission = false;
                }
                errors.push(CollectorError::new(
                    if err.kind() == io::ErrorKind::PermissionDenied {
                        "permission_required"
                    } else {
                        "socket_table_unavailable"
                    },
                    format!(
                        "{} table {} could not be read: {}",
                        kind.label(),
                        path.display(),
                        err
                    ),
                ));
            }
        }
    }
    if truncated {
        errors.push(CollectorError::new(
            "socket_list_truncated",
            format!("socket inventory exceeded {MAX_SOCKET_ENTRIES} entries and was truncated"),
        ));
    }

    let inode_map = collect_inode_map(proc_root);
    let processes = super::processes::collect_processes(proc_root);
    let names: HashMap<u32, String> = processes
        .data
        .iter()
        .map(|process| (process.pid, process.name.clone()))
        .collect();
    if processes.status != CollectorStatus::Success {
        let code = processes
            .errors
            .first()
            .map(|error| error.code.clone())
            .unwrap_or_else(|| "process_map_incomplete".to_owned());
        errors.push(CollectorError::new(
            "process_attribution_incomplete",
            format!(
                "process names may be missing from socket rows ({code}); socket ownership is still reported where available"
            ),
        ));
    }

    let sockets = build_socket_entries(&rows, &inode_map, &names);

    let status = if successful_tables == 0 {
        if all_permission {
            CollectorStatus::PermissionRequired
        } else {
            CollectorStatus::Failed
        }
    } else if errors.is_empty() {
        CollectorStatus::Success
    } else {
        CollectorStatus::Partial
    };

    CollectorOutput {
        status,
        data: sockets,
        errors,
    }
}

/// Build an inode-to-PID map from `/proc/<pid>/fd` socket links.
///
/// Permission failures are expected for other users' processes and are
/// silently skipped; attribution is enrichment, not coverage.
fn collect_inode_map(proc_root: &Path) -> HashMap<u64, u32> {
    let mut map = HashMap::new();
    let Ok(entries) = fs::read_dir(proc_root) else {
        return map;
    };
    let mut scanned = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_text) = name.to_str() else {
            continue;
        };
        if pid_text.is_empty() || !pid_text.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = pid_text.parse::<u32>() else {
            continue;
        };
        scanned += 1;
        if scanned > MAX_ATTRIBUTION_PIDS {
            break;
        }
        let Ok(fd_dir) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        let mut inspected = 0usize;
        for fd in fd_dir.flatten() {
            inspected += 1;
            if inspected > MAX_FDS_PER_PID {
                break;
            }
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            if let Some(inode) = parse_socket_link(&target.to_string_lossy()) {
                map.entry(inode).or_insert(pid);
            }
        }
    }
    map
}

fn read_bounded(path: &Path) -> io::Result<String> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_TABLE_BYTES as u64 {
        return Err(io::Error::other("table file exceeds the size limit"));
    }
    fs::read_to_string(path)
}
