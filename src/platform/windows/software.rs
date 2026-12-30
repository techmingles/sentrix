//! Windows installed-software inventory from uninstall registry keys.
//!
//! Read-only enumeration of `Uninstall` subkeys in the 64-bit and 32-bit
//! HKLM views plus the current-user hive. Only display name, version, and
//! publisher are read; entries without a display name and entries marked
//! `SystemComponent = 1` are skipped.

use std::io::{self, ErrorKind};

use winreg::RegKey;
use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
};

use crate::model::{
    CollectorError, CollectorOutput, CollectorStatus, InstalledSoftware, MAX_TEXT_FIELD_CHARS,
    SoftwareSource, clean_optional,
};

const UNINSTALL_PATH: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
const MAX_SOFTWARE_ITEMS: usize = 5000;
const MAX_VERSION_CHARS: usize = 128;

struct UninstallSource {
    hive: winreg::HKEY,
    flags: u32,
    source: SoftwareSource,
    label: &'static str,
}

pub(super) fn collect_installed_software() -> CollectorOutput<Vec<InstalledSoftware>> {
    let sources = [
        UninstallSource {
            hive: HKEY_LOCAL_MACHINE,
            flags: KEY_READ | KEY_WOW64_64KEY,
            source: SoftwareSource::WindowsRegistry64,
            label: "HKLM 64-bit uninstall registry",
        },
        UninstallSource {
            hive: HKEY_LOCAL_MACHINE,
            flags: KEY_READ | KEY_WOW64_32KEY,
            source: SoftwareSource::WindowsRegistry32,
            label: "HKLM 32-bit uninstall registry",
        },
        UninstallSource {
            hive: HKEY_CURRENT_USER,
            flags: KEY_READ,
            source: SoftwareSource::WindowsRegistryUser,
            label: "HKCU uninstall registry",
        },
    ];

    let mut items = Vec::new();
    let mut errors = Vec::new();
    let mut successful_sources = 0usize;
    let mut all_failures_are_permission = true;
    let mut truncated = false;

    for spec in sources {
        if truncated {
            break;
        }
        let root = RegKey::predef(spec.hive);
        match collect_from_uninstall_key(&root, spec.flags, spec.source, &mut items) {
            Ok(source_truncated) => {
                successful_sources += 1;
                truncated |= source_truncated;
            }
            Err(err) => {
                if err.kind() != ErrorKind::PermissionDenied {
                    all_failures_are_permission = false;
                }
                errors.push(CollectorError::new(
                    error_code(&err),
                    format!("{}: {}", spec.label, err),
                ));
            }
        }
    }

    if truncated {
        errors.push(CollectorError::new(
            "software_list_truncated",
            format!(
                "installed software list exceeded {MAX_SOFTWARE_ITEMS} entries and was truncated"
            ),
        ));
    }

    let status = if errors.is_empty() {
        CollectorStatus::Success
    } else if successful_sources == 0 {
        if all_failures_are_permission {
            CollectorStatus::PermissionRequired
        } else {
            CollectorStatus::Failed
        }
    } else {
        CollectorStatus::Partial
    };

    CollectorOutput {
        status,
        data: items,
        errors,
    }
}

fn collect_from_uninstall_key(
    root: &RegKey,
    flags: u32,
    source: SoftwareSource,
    items: &mut Vec<InstalledSoftware>,
) -> io::Result<bool> {
    let key = match root.open_subkey_with_flags(UNINSTALL_PATH, flags) {
        Ok(key) => key,
        // An absent uninstall key simply means zero entries from that scope.
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };

    let mut truncated = false;
    for subkey_name in key.enum_keys() {
        if items.len() >= MAX_SOFTWARE_ITEMS {
            truncated = true;
            break;
        }
        let subkey_name = match subkey_name {
            Ok(name) => name,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let subkey = match key.open_subkey(&subkey_name) {
            Ok(subkey) => subkey,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };

        let display_name: Option<String> = subkey.get_value("DisplayName").ok();
        let version: Option<String> = subkey.get_value("DisplayVersion").ok();
        let publisher: Option<String> = subkey.get_value("Publisher").ok();
        let system_component: Option<u32> = subkey.get_value("SystemComponent").ok();

        if let Some(entry) = build_software_entry(
            display_name.as_deref(),
            version.as_deref(),
            publisher.as_deref(),
            system_component,
            source,
        ) {
            items.push(entry);
        }
    }

    Ok(truncated)
}

fn build_software_entry(
    display_name: Option<&str>,
    version: Option<&str>,
    publisher: Option<&str>,
    system_component: Option<u32>,
    source: SoftwareSource,
) -> Option<InstalledSoftware> {
    if system_component == Some(1) {
        return None;
    }
    let name = clean_optional(display_name, MAX_TEXT_FIELD_CHARS)?;
    Some(InstalledSoftware {
        name,
        version: clean_optional(version, MAX_VERSION_CHARS),
        publisher: clean_optional(publisher, MAX_TEXT_FIELD_CHARS),
        architecture: None,
        source,
    })
}

fn error_code(err: &io::Error) -> &'static str {
    if err.kind() == ErrorKind::PermissionDenied {
        "permission_required"
    } else {
        "registry_error"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_fixture_is_cleaned_and_bounded() {
        let entry = build_software_entry(
            Some("  Example\tApp  "),
            Some(" 1.2.3 "),
            Some(" Example Corp \n"),
            None,
            SoftwareSource::WindowsRegistry64,
        )
        .expect("valid entry");
        assert_eq!(entry.name, "Example App");
        assert_eq!(entry.version.as_deref(), Some("1.2.3"));
        assert_eq!(entry.publisher.as_deref(), Some("Example Corp"));
        assert_eq!(entry.architecture, None);
        assert_eq!(entry.source, SoftwareSource::WindowsRegistry64);
    }

    #[test]
    fn missing_or_blank_display_name_is_skipped() {
        assert!(
            build_software_entry(
                None,
                Some("1.0"),
                None,
                None,
                SoftwareSource::WindowsRegistry64
            )
            .is_none()
        );
        assert!(
            build_software_entry(
                Some("   "),
                Some("1.0"),
                None,
                None,
                SoftwareSource::WindowsRegistry64
            )
            .is_none()
        );
    }

    #[test]
    fn system_components_are_skipped() {
        assert!(
            build_software_entry(
                Some("Hidden Component"),
                Some("1.0"),
                None,
                Some(1),
                SoftwareSource::WindowsRegistry32,
            )
            .is_none()
        );
        assert!(
            build_software_entry(
                Some("Visible Component"),
                Some("1.0"),
                None,
                Some(0),
                SoftwareSource::WindowsRegistry32,
            )
            .is_some()
        );
    }

    #[test]
    fn fixture_with_control_characters_truncates() {
        let long = format!("App {} END", "x".repeat(400));
        let entry = build_software_entry(
            Some(&long),
            Some(&"9".repeat(300)),
            None,
            None,
            SoftwareSource::WindowsRegistryUser,
        )
        .expect("entry");
        assert_eq!(entry.name.chars().count(), MAX_TEXT_FIELD_CHARS);
        assert!(!entry.name.contains('\t'));
        assert_eq!(
            entry.version.as_deref().map(str::len),
            Some(MAX_VERSION_CHARS)
        );
    }

    #[test]
    fn missing_version_and_publisher_are_none() {
        let entry = build_software_entry(
            Some("App"),
            None,
            Some("  "),
            None,
            SoftwareSource::WindowsRegistry64,
        )
        .expect("entry");
        assert_eq!(entry.version, None);
        assert_eq!(entry.publisher, None);
    }
}
