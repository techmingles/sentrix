//! Pure parsers for Linux inventory sources.
//!
//! These parsers have no OS dependencies and are exercised with fixture files
//! so tests never depend on the developer machine's state.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use thiserror::Error;

use crate::model::{
    InstalledSoftware, MAX_TEXT_FIELD_CHARS, SoftwareSource, clean_optional, clean_text,
};

const MAX_VERSION_CHARS: usize = 256;
const MAX_ARCH_CHARS: usize = 64;

/// Parse `os-release` `KEY=VALUE` content into a map.
///
/// Comments, blank lines, and lines without `=` are ignored. Double-quoted
/// values support the standard `\"`, `\\`, `\$`, and `` \` `` escapes; single
/// quotes are taken literally.
pub fn parse_os_release(input: &str) -> BTreeMap<String, String> {
    let mut values = BTreeMap::new();
    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_')
        {
            continue;
        }
        values.insert(key.to_owned(), unquote_os_release_value(value.trim()));
    }
    values
}

fn unquote_os_release_value(value: &str) -> String {
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        let inner = &value[1..value.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some(next @ ('"' | '\\' | '$' | '`')) => out.push(next),
                    Some(next) => {
                        out.push('\\');
                        out.push(next);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        out
    } else if value.len() >= 2 && value.starts_with('\'') && value.ends_with('\'') {
        value[1..value.len() - 1].to_owned()
    } else {
        value.to_owned()
    }
}

/// Result of parsing a dpkg status database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpkgParseResult {
    /// Installed packages found in the status file.
    pub packages: Vec<InstalledSoftware>,
    /// Records that were syntactically invalid or missing a package name.
    pub malformed_records: usize,
}

#[derive(Debug, Default)]
struct DpkgRecord {
    package: Option<String>,
    status: Option<String>,
    version: Option<String>,
    architecture: Option<String>,
    maintainer: Option<String>,
    invalid: bool,
}

/// Parse `/var/lib/dpkg/status` content into installed-package records.
///
/// Only records with `Status: install ok installed` are returned. Continuation
/// lines (including multi-line descriptions) are ignored. Records for removed
/// or config-only packages are skipped.
pub fn parse_dpkg_status(input: &str) -> DpkgParseResult {
    let mut result = DpkgParseResult {
        packages: Vec::new(),
        malformed_records: 0,
    };
    let mut record = DpkgRecord::default();
    let mut has_any_field = false;

    for raw_line in input.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            finalize_dpkg_record(
                &mut record,
                &mut has_any_field,
                &mut result.packages,
                &mut result.malformed_records,
            );
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            // Continuation line belonging to the previous field.
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            has_any_field = true;
            record.invalid = true;
            continue;
        };
        has_any_field = true;
        let value = value.trim();
        match key {
            "Package" => record.package = Some(value.to_owned()),
            "Status" => record.status = Some(value.to_owned()),
            "Version" => record.version = Some(value.to_owned()),
            "Architecture" => record.architecture = Some(value.to_owned()),
            "Maintainer" => record.maintainer = Some(value.to_owned()),
            _ => {}
        }
    }

    finalize_dpkg_record(
        &mut record,
        &mut has_any_field,
        &mut result.packages,
        &mut result.malformed_records,
    );
    result
}

fn finalize_dpkg_record(
    record: &mut DpkgRecord,
    has_any_field: &mut bool,
    packages: &mut Vec<InstalledSoftware>,
    malformed_records: &mut usize,
) {
    if !std::mem::take(has_any_field) {
        return;
    }
    let record = std::mem::take(record);
    if record.invalid {
        *malformed_records += 1;
        return;
    }
    if record.status.as_deref() != Some("install ok installed") {
        return;
    }
    let Some(package) = clean_optional(record.package.as_deref(), MAX_TEXT_FIELD_CHARS) else {
        *malformed_records += 1;
        return;
    };

    packages.push(InstalledSoftware {
        name: package,
        version: clean_optional(record.version.as_deref(), MAX_VERSION_CHARS),
        publisher: clean_optional(record.maintainer.as_deref(), MAX_TEXT_FIELD_CHARS),
        architecture: clean_optional(record.architecture.as_deref(), MAX_ARCH_CHARS),
        source: SoftwareSource::Dpkg,
    });
}

/// Parsed fields from `/proc/<pid>/stat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProcStat {
    /// Process ID from the first field.
    pub pid: u32,
    /// Process name from inside the parentheses (may contain spaces or `)`).
    pub name: String,
    /// Parent process ID from field 4 (second field after `)`).
    pub parent_pid: Option<u32>,
    /// Thread count from field 20 (18th field after `)`).
    pub thread_count: Option<u32>,
}

/// Errors returned when parsing a malformed `/proc/<pid>/stat` line.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProcStatError {
    /// No opening parenthesis was found.
    #[error("missing opening parenthesis")]
    MissingOpenParen,
    /// No closing parenthesis was found after the opening one.
    #[error("missing closing parenthesis")]
    MissingCloseParen,
    /// The PID field was not a valid unsigned integer.
    #[error("invalid pid")]
    InvalidPid,
    /// The parent PID field was missing or invalid.
    #[error("missing parent pid")]
    MissingParentPid,
}

/// Parse a `/proc/<pid>/stat` line.
///
/// The process name is located by the first `(` and the last `)` so names
/// containing spaces or parentheses remain intact.
pub fn parse_proc_stat(input: &str) -> Result<ParsedProcStat, ProcStatError> {
    let line = input.trim_end_matches(['\r', '\n']);
    let open = line.find('(').ok_or(ProcStatError::MissingOpenParen)?;
    let close = line.rfind(')').ok_or(ProcStatError::MissingCloseParen)?;
    if close < open {
        return Err(ProcStatError::MissingCloseParen);
    }

    let pid = line[..open]
        .trim()
        .parse::<u32>()
        .map_err(|_| ProcStatError::InvalidPid)?;
    let name = clean_text(&line[open + 1..close], MAX_TEXT_FIELD_CHARS);

    let rest = line.get(close + 1..).unwrap_or("").trim_start();
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let parent_pid = fields
        .get(1)
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or(ProcStatError::MissingParentPid)?;
    let thread_count = fields.get(17).and_then(|value| value.parse::<u32>().ok());

    Ok(ParsedProcStat {
        pid,
        name,
        parent_pid: Some(parent_pid),
        thread_count,
    })
}

/// Normalize a sysfs MAC address to lowercase colon-separated form.
///
/// Returns `None` for invalid values and for the all-zero loopback placeholder.
pub fn parse_mac_address(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let groups: Vec<&str> = trimmed.split(':').collect();
    if groups.len() != 6 {
        return None;
    }
    if !groups
        .iter()
        .all(|group| group.len() == 2 && group.chars().all(|ch| ch.is_ascii_hexdigit()))
    {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "00:00:00:00:00:00" {
        return None;
    }
    Some(lower)
}

/// Count the prefix length represented by an IPv4 netmask.
pub fn prefix_len_v4(mask: Ipv4Addr) -> u8 {
    u32::from(mask).count_ones() as u8
}

/// Count the prefix length represented by an IPv6 netmask.
pub fn prefix_len_v6(mask: Ipv6Addr) -> u8 {
    u128::from(mask).count_ones() as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    const OS_RELEASE: &str = include_str!("../../../tests/fixtures/linux/os-release");
    const DPKG_STATUS: &str = include_str!("../../../tests/fixtures/linux/dpkg_status");

    #[test]
    fn os_release_fixture_is_parsed() {
        let values = parse_os_release(OS_RELEASE);
        assert_eq!(values.get("NAME").map(String::as_str), Some("Ubuntu"));
        assert_eq!(values.get("VERSION_ID").map(String::as_str), Some("24.04"));
        assert_eq!(
            values.get("VERSION").map(String::as_str),
            Some("24.04.1 LTS (Noble Numbat)")
        );
        assert_eq!(values.get("ID").map(String::as_str), Some("ubuntu"));
        assert_eq!(values.get("LOGO").map(String::as_str), Some("ubuntu-logo"));
    }

    #[test]
    fn os_release_handles_quotes_escapes_and_malformed_lines() {
        let input = r#"
# comment
NAME="Quoted \"Name\" \\ \$ \` value"
SINGLE='literal \n value'
PLAIN=unquoted=with=equals
lowercase=ignored
NO_EQUALS_LINE
=missing-key
EMPTY=
"#;
        let values = parse_os_release(input);
        assert_eq!(
            values.get("NAME").map(String::as_str),
            Some("Quoted \"Name\" \\ $ ` value")
        );
        assert_eq!(
            values.get("SINGLE").map(String::as_str),
            Some(r"literal \n value")
        );
        assert_eq!(
            values.get("PLAIN").map(String::as_str),
            Some("unquoted=with=equals")
        );
        assert_eq!(values.get("EMPTY").map(String::as_str), Some(""));
        assert!(!values.contains_key("lowercase"));
        assert!(!values.contains_key("NO_EQUALS_LINE"));
    }

    #[test]
    fn dpkg_fixture_returns_only_installed_packages() {
        let result = parse_dpkg_status(DPKG_STATUS);
        assert_eq!(result.malformed_records, 0);
        assert_eq!(result.packages.len(), 3);
        assert_eq!(result.packages[0].name, "adduser");
        assert_eq!(result.packages[1].name, "base-files");
        assert_eq!(result.packages[2].name, "libfoo");
        assert!(
            result
                .packages
                .iter()
                .all(|pkg| pkg.name != "removed-package")
        );
    }

    #[test]
    fn dpkg_handles_last_record_without_trailing_blank_line_and_crlf() {
        let input = "Package: last-one\r\nStatus: install ok installed\r\nVersion: 1.0\r\nArchitecture: amd64\r\nDescription: test\r\n one\r\n";
        let result = parse_dpkg_status(input);
        assert_eq!(result.malformed_records, 0);
        assert_eq!(result.packages.len(), 1);
        assert_eq!(result.packages[0].name, "last-one");
        assert_eq!(result.packages[0].version.as_deref(), Some("1.0"));
        assert_eq!(result.packages[0].architecture.as_deref(), Some("amd64"));
        assert_eq!(result.packages[0].publisher, None);
    }

    #[test]
    fn dpkg_counts_malformed_installed_records() {
        let input = "Status: install ok installed\nVersion: 1.0\n\nthis line has no colon\nPackage: missing-name\n\nPackage: ok\nStatus: install ok installed\n";
        let result = parse_dpkg_status(input);
        assert_eq!(result.packages.len(), 1);
        assert_eq!(result.packages[0].name, "ok");
        assert_eq!(result.malformed_records, 2);
    }

    #[test]
    fn proc_stat_parses_fixture_with_spaces_and_parentheses() {
        let stat = include_str!("../../../tests/fixtures/linux/proc/42/stat");
        let parsed = parse_proc_stat(stat).expect("valid stat");
        assert_eq!(parsed.pid, 42);
        assert_eq!(parsed.name, "Web Content (tab)");
        assert_eq!(parsed.parent_pid, Some(7));
        assert_eq!(parsed.thread_count, Some(5));
    }

    #[test]
    fn proc_stat_reports_expected_errors() {
        assert_eq!(
            parse_proc_stat("1 no parens"),
            Err(ProcStatError::MissingOpenParen)
        );
        assert_eq!(
            parse_proc_stat("1 (open only"),
            Err(ProcStatError::MissingCloseParen)
        );
        assert_eq!(
            parse_proc_stat("abc (proc) S 1"),
            Err(ProcStatError::InvalidPid)
        );
        assert_eq!(
            parse_proc_stat("1 (proc) S"),
            Err(ProcStatError::MissingParentPid)
        );
    }

    #[test]
    fn proc_stat_without_thread_count_still_parses() {
        let parsed = parse_proc_stat("9 (short) S 3").expect("minimal valid stat");
        assert_eq!(parsed.pid, 9);
        assert_eq!(parsed.name, "short");
        assert_eq!(parsed.parent_pid, Some(3));
        assert_eq!(parsed.thread_count, None);
    }

    #[test]
    fn mac_address_normalization_rejects_invalid_values() {
        assert_eq!(
            parse_mac_address("00:1A:2b:3C:4d:5E\n").as_deref(),
            Some("00:1a:2b:3c:4d:5e")
        );
        assert_eq!(parse_mac_address("00:00:00:00:00:00"), None);
        assert_eq!(parse_mac_address("00:1a:2b:3c:4d"), None);
        assert_eq!(parse_mac_address("00:1a:2b:3c:4d:zz"), None);
        assert_eq!(parse_mac_address(""), None);
    }

    #[test]
    fn prefix_lengths_are_counted() {
        assert_eq!(prefix_len_v4(Ipv4Addr::new(255, 255, 255, 0)), 24);
        assert_eq!(prefix_len_v4(Ipv4Addr::new(255, 255, 255, 255)), 32);
        assert_eq!(prefix_len_v4(Ipv4Addr::UNSPECIFIED), 0);
        assert_eq!(
            prefix_len_v6("ffff:ffff:ffff:ffff::".parse().expect("ipv6")),
            64
        );
        assert_eq!(prefix_len_v6(Ipv6Addr::LOCALHOST), 128);
    }
}
