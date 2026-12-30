//! Linux installed-software inventory from the dpkg status database.
//!
//! Reads `/var/lib/dpkg/status` directly (no subprocesses, no APT network
//! access) and returns only records with `Status: install ok installed`.
//! The APT cache is a front-end to dpkg, so this covers the native package
//! source without invoking external commands.

use std::fs;
use std::io;
use std::path::Path;

use super::parsers;
use crate::model::{CollectorError, CollectorOutput, InstalledSoftware};

const MAX_SOFTWARE_ITEMS: usize = 5000;
/// Upper bound on the status file read into memory (64 MiB is far above a
/// typical Ubuntu desktop status database, roughly 5-15 MiB).
const MAX_STATUS_FILE_BYTES: u64 = 64 * 1024 * 1024;

pub(super) fn collect_installed_software(path: &Path) -> CollectorOutput<Vec<InstalledSoftware>> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return CollectorOutput::unsupported(
                "dpkg status database not found; package inventory is unavailable on this host",
            );
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return CollectorOutput::permission_required(
                "permission_required",
                "cannot read the dpkg status database: access denied",
            );
        }
        Err(err) => {
            return CollectorOutput::failed(
                "dpkg_status_unavailable",
                format!("cannot stat dpkg status database: {err}"),
            );
        }
    };

    if metadata.len() == 0 {
        return CollectorOutput::failed(
            "dpkg_status_empty",
            "dpkg status database is empty; software inventory is unavailable",
        );
    }
    if metadata.len() > MAX_STATUS_FILE_BYTES {
        return CollectorOutput::failed(
            "dpkg_status_too_large",
            format!("dpkg status database exceeds the {MAX_STATUS_FILE_BYTES}-byte read limit"),
        );
    }

    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return CollectorOutput::unsupported(
                "dpkg status database not found; package inventory is unavailable on this host",
            );
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return CollectorOutput::permission_required(
                "permission_required",
                "cannot read the dpkg status database: access denied",
            );
        }
        Err(err) => {
            return CollectorOutput::failed(
                "dpkg_status_unreadable",
                format!("cannot read dpkg status database: {err}"),
            );
        }
    };

    if content.trim().is_empty() {
        return CollectorOutput::failed(
            "dpkg_status_empty",
            "dpkg status database is empty; software inventory is unavailable",
        );
    }

    let parsed = parsers::parse_dpkg_status(&content);
    let mut packages = parsed.packages;
    let mut errors = Vec::new();
    let mut truncated = false;

    if packages.len() > MAX_SOFTWARE_ITEMS {
        packages.truncate(MAX_SOFTWARE_ITEMS);
        truncated = true;
    }

    if parsed.malformed_records > 0 {
        errors.push(CollectorError::new(
            "dpkg_malformed_records",
            format!(
                "skipped {} malformed record(s) in the dpkg status database",
                parsed.malformed_records
            ),
        ));
    }
    if truncated {
        errors.push(CollectorError::new(
            "software_list_truncated",
            format!(
                "installed software list exceeded {MAX_SOFTWARE_ITEMS} entries and was truncated"
            ),
        ));
    }

    if errors.is_empty() {
        if packages.is_empty() {
            CollectorOutput::partial(
                packages,
                vec![CollectorError::new(
                    "dpkg_no_installed_records",
                    "dpkg status database contained no installed package records",
                )],
            )
        } else {
            CollectorOutput::success(packages)
        }
    } else {
        CollectorOutput::partial(packages, errors)
    }
}
