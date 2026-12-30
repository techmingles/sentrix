//! Linux process inventory using `/proc/<pid>/stat` and `/proc/<pid>/exe`.
//!
//! Only bounded metadata is collected: PID, parent PID, process name, thread
//! count, and the executable path when the current user may read the
//! `/proc/<pid>/exe` symlink. Command-line arguments (`/proc/<pid>/cmdline`)
//! and environment (`/proc/<pid>/environ`) are never read.

use std::fs;
use std::io;
use std::path::Path;

use super::parsers;
use crate::model::{
    CollectorError, CollectorOutput, MAX_PATH_FIELD_CHARS, ProcessInfo, clean_optional,
};

const MAX_PROCESS_ITEMS: usize = 4096;

pub(super) fn collect_processes(proc_root: &Path) -> CollectorOutput<Vec<ProcessInfo>> {
    let entries = match fs::read_dir(proc_root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return CollectorOutput::permission_required(
                "permission_required",
                format!("cannot read {}: access denied", proc_root.display()),
            );
        }
        Err(err) => {
            return CollectorOutput::failed(
                "proc_unavailable",
                format!("cannot read {}: {err}", proc_root.display()),
            );
        }
    };

    let mut processes = Vec::new();
    let mut unreadable_entries = 0usize;
    let mut malformed_entries = 0usize;
    let mut permission_limited = false;
    let mut truncated = false;

    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                unreadable_entries += 1;
                continue;
            }
        };

        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        if name.parse::<u32>().is_err() {
            continue;
        }
        if processes.len() >= MAX_PROCESS_ITEMS {
            truncated = true;
            break;
        }

        let pid_dir = entry.path();
        let stat_path = pid_dir.join("stat");
        let content = match fs::read_to_string(&stat_path) {
            Ok(content) => content,
            // The process exited between directory enumeration and reading.
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                permission_limited = true;
                continue;
            }
            Err(_) => {
                unreadable_entries += 1;
                continue;
            }
        };

        let parsed = match parsers::parse_proc_stat(&content) {
            Ok(parsed) => parsed,
            Err(_) => {
                malformed_entries += 1;
                continue;
            }
        };

        // The target is only readable for processes owned by the current user
        // (or when running with CAP_SYS_PTRACE); absence is not an error.
        let executable = fs::read_link(pid_dir.join("exe")).ok().and_then(|path| {
            clean_optional(Some(path.to_string_lossy().as_ref()), MAX_PATH_FIELD_CHARS)
        });

        processes.push(ProcessInfo {
            pid: parsed.pid,
            parent_pid: parsed.parent_pid,
            name: parsed.name,
            executable,
            thread_count: parsed.thread_count,
        });
    }

    processes.sort_by_key(|process| process.pid);

    let mut errors = Vec::new();
    if truncated {
        errors.push(CollectorError::new(
            "process_list_truncated",
            format!("process list exceeded {MAX_PROCESS_ITEMS} entries and was truncated"),
        ));
    }
    if malformed_entries > 0 {
        errors.push(CollectorError::new(
            "process_stat_parse_errors",
            format!("skipped {malformed_entries} malformed /proc/<pid>/stat entrie(s)"),
        ));
    }
    if unreadable_entries > 0 {
        errors.push(CollectorError::new(
            "process_entries_unreadable",
            format!("skipped {unreadable_entries} unreadable /proc entrie(s)"),
        ));
    }
    if permission_limited {
        errors.push(CollectorError::new(
            "permission_limited",
            "some /proc/<pid>/stat entries could not be read: access denied",
        ));
    }

    if errors.is_empty() {
        CollectorOutput::success(processes)
    } else if processes.is_empty() && permission_limited {
        CollectorOutput::permission_required(
            "permission_required",
            format!(
                "no process metadata could be read from {}: access denied",
                proc_root.display()
            ),
        )
    } else {
        CollectorOutput::partial(processes, errors)
    }
}
