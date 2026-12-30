//! Windows process inventory using a Toolhelp32 snapshot.
//!
//! Only bounded metadata is collected: PID, parent PID, executable name, full
//! executable path when readable, and thread count. Command-line arguments are
//! never requested or stored.

use std::mem::size_of;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

use crate::model::{
    CollectorError, CollectorOutput, MAX_PATH_FIELD_CHARS, MAX_TEXT_FIELD_CHARS, ProcessInfo,
    clean_optional, clean_text,
};

const MAX_PROCESS_ITEMS: usize = 4096;
const IMAGE_PATH_BUFFER_LEN: usize = 1024;

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        // SAFETY: the handle was returned by a successful Win32 open/snapshot call.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub(super) fn collect_processes() -> CollectorOutput<Vec<ProcessInfo>> {
    // SAFETY: CreateToolhelp32Snapshot has no pointer preconditions.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
        let err = std::io::Error::last_os_error();
        return CollectorOutput::failed(
            "process_snapshot_failed",
            format!("CreateToolhelp32Snapshot failed: {err}"),
        );
    }
    let _guard = HandleGuard(snapshot);

    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..PROCESSENTRY32W::default()
    };
    // SAFETY: `entry` is valid for writes and `dwSize` is initialized.
    if unsafe { Process32FirstW(snapshot, &mut entry) } == 0 {
        let err = std::io::Error::last_os_error();
        return CollectorOutput::failed(
            "process_enumeration_failed",
            format!("Process32FirstW failed: {err}"),
        );
    }

    let mut processes = Vec::new();
    let mut truncated = false;
    loop {
        if processes.len() >= MAX_PROCESS_ITEMS {
            truncated = true;
            break;
        }

        let name = clean_text(
            &utf16_nul_terminated(&entry.szExeFile),
            MAX_TEXT_FIELD_CHARS,
        );
        let executable = query_executable_path(entry.th32ProcessID)
            .and_then(|path| clean_optional(Some(path.as_str()), MAX_PATH_FIELD_CHARS));

        processes.push(ProcessInfo {
            pid: entry.th32ProcessID,
            parent_pid: Some(entry.th32ParentProcessID),
            name,
            executable,
            thread_count: Some(entry.cntThreads),
        });

        // SAFETY: snapshot and entry remain valid for the loop.
        if unsafe { Process32NextW(snapshot, &mut entry) } == 0 {
            break;
        }
    }

    processes.sort_by_key(|process| process.pid);

    if truncated {
        CollectorOutput::partial(
            processes,
            vec![CollectorError::new(
                "process_list_truncated",
                format!("process list exceeded {MAX_PROCESS_ITEMS} entries and was truncated"),
            )],
        )
    } else {
        CollectorOutput::success(processes)
    }
}

fn query_executable_path(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    // SAFETY: OpenProcess has no pointer preconditions; null is returned on failure.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let _guard = HandleGuard(handle);

    let mut buffer = vec![0u16; IMAGE_PATH_BUFFER_LEN];
    let mut size = u32::try_from(buffer.len()).ok()?;
    // SAFETY: buffer is writable for `size` UTF-16 code units; `size` is a
    // valid in/out length pointer.
    let ok = unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buffer.as_mut_ptr(), &mut size)
    };
    if ok == 0 {
        return None;
    }
    let len = usize::try_from(size).ok()?.min(buffer.len());
    Some(String::from_utf16_lossy(&buffer[..len]))
}

fn utf16_nul_terminated(field: &[u16]) -> String {
    let len = field
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(field.len());
    String::from_utf16_lossy(&field[..len])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_field_stops_at_first_nul() {
        let units = [b'S' as u16, b'v' as u16, b'c' as u16, 0, b'X' as u16];
        assert_eq!(utf16_nul_terminated(&units), "Svc");
        assert_eq!(utf16_nul_terminated(&[]), "");
        assert_eq!(utf16_nul_terminated(&[0, 65]), "");
    }

    #[test]
    fn utf16_field_replaces_unpaired_surrogates() {
        let units = [0xD800, b'a' as u16, 0];
        assert_eq!(utf16_nul_terminated(&units), "\u{FFFD}a");
    }

    #[test]
    fn pid_zero_has_no_executable_path() {
        assert_eq!(query_executable_path(0), None);
    }
}
