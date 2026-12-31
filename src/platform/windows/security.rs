//! Windows security telemetry: Security Event Log, Defender Firewall profile
//! state, critical service state, and best-effort Defender status.
//!
//! All reads are read-only. Missing permissions, missing audit policy, and
//! unsupported firewall rule enumeration are reported explicitly and never
//! treated as a clean result.

use std::io::ErrorKind;
use std::mem::size_of;

use chrono::{DateTime, Utc};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS,
    ERROR_SERVICE_DOES_NOT_EXIST, GetLastError,
};
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
    EvtRender, EvtRenderEventXml,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
    SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
};
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};

use crate::model::{
    AuthEvent, AuthEventKind, CRITICAL_SERVICES, CollectorError, CollectorOutput, CollectorStatus,
    DefenderStatus, FirewallProfile, FirewallProfileKind, FirewallSnapshot, ServiceRunState,
    ServiceState, clean_text,
};

const SECURITY_CHANNEL: &str = "Security";
const SECURITY_QUERY: &str = "*[System[(EventID=4625 or EventID=4624 or EventID=4740)]]";
const EVENT_BATCH_SIZE: usize = 16;
const MAX_EVENTS_PER_COLLECT: usize = 128;
const MAX_EVENT_XML_BYTES: usize = 64 * 1024;

const FIREWALL_POLICY_KEY: &str =
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";

pub(super) fn collect_auth_events() -> CollectorOutput<Vec<AuthEvent>> {
    let query_wide = wide_null(SECURITY_QUERY);
    let channel_wide = wide_null(SECURITY_CHANNEL);

    // SAFETY: both strings are valid NUL-terminated UTF-16 buffers for the call.
    let result = unsafe {
        EvtQuery(
            0,
            channel_wide.as_ptr(),
            query_wide.as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        )
    };
    if result == 0 {
        let code = unsafe { GetLastError() };
        return auth_query_failure(code);
    }
    let result = EvtHandle(result);
    let mut events = Vec::new();
    let mut errors = Vec::new();
    let mut hit_limit = false;
    let now = Utc::now();

    'batches: while events.len() < MAX_EVENTS_PER_COLLECT {
        let mut handles: [EVT_HANDLE; EVENT_BATCH_SIZE] = [0; EVENT_BATCH_SIZE];
        let mut returned: u32 = 0;
        // SAFETY: handles is writable for EVENT_BATCH_SIZE elements and
        // `returned` is a valid out pointer.
        let ok = unsafe {
            EvtNext(
                result.0,
                EVENT_BATCH_SIZE as u32,
                handles.as_mut_ptr(),
                2_000,
                0,
                &mut returned,
            )
        };
        let count = usize::try_from(returned).unwrap_or(0).min(EVENT_BATCH_SIZE);
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code != ERROR_NO_MORE_ITEMS && code != ERROR_ACCESS_DENIED {
                errors.push(CollectorError::new(
                    "event_log_read_failed",
                    format!("reading Security event batch failed with Windows error {code}"),
                ));
            }
            if code == ERROR_ACCESS_DENIED {
                // Close any handles defensively before returning the error.
                for handle in handles.iter().take(count) {
                    close_event(*handle);
                }
                return CollectorOutput::permission_required(
                    "permission_required",
                    "reading the Windows Security event log requires elevated privileges or Event Log Readers membership",
                );
            }
        }

        for &handle in handles.iter().take(count) {
            if events.len() >= MAX_EVENTS_PER_COLLECT {
                hit_limit = true;
                close_event(handle);
                continue;
            }
            match render_event_xml(handle) {
                Ok(xml) => {
                    if let Some(event) = parse_security_event_xml(&xml, now) {
                        events.push(event);
                    }
                }
                Err(code) => errors.push(CollectorError::new(
                    "event_render_failed",
                    format!("rendering a Security event failed with Windows error {code}"),
                )),
            }
            close_event(handle);
        }

        if ok == 0 || count < EVENT_BATCH_SIZE {
            if count > 0 && events.len() >= MAX_EVENTS_PER_COLLECT {
                hit_limit = true;
            }
            break 'batches;
        }
        if events.len() >= MAX_EVENTS_PER_COLLECT {
            hit_limit = true;
            break;
        }
    }

    if hit_limit {
        errors.push(CollectorError::new(
            "auth_event_window_truncated",
            format!(
                "Security event read capped at the most recent {MAX_EVENTS_PER_COLLECT} events"
            ),
        ));
    }

    events.sort_by_key(|event| event.timestamp);

    if errors.is_empty() && !hit_limit {
        CollectorOutput::success(events)
    } else if events.is_empty()
        && errors
            .iter()
            .all(|error| error.code == "permission_required")
    {
        CollectorOutput::permission_required(
            "permission_required",
            "reading the Windows Security event log requires elevated privileges",
        )
    } else {
        CollectorOutput::partial(events, errors)
    }
}

fn auth_query_failure(code: u32) -> CollectorOutput<Vec<AuthEvent>> {
    if code == ERROR_ACCESS_DENIED {
        CollectorOutput::permission_required(
            "permission_required",
            "reading the Windows Security event log requires elevated privileges or Event Log Readers membership",
        )
    } else {
        CollectorOutput::failed(
            "event_log_query_failed",
            format!("opening the Windows Security event log failed with Windows error {code}"),
        )
    }
}

struct EvtHandle(EVT_HANDLE);

impl Drop for EvtHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: handle came from EvtQuery and is closed exactly once.
            unsafe {
                EvtClose(self.0);
            }
        }
    }
}

fn close_event(handle: EVT_HANDLE) {
    if handle != 0 {
        // SAFETY: handle came from EvtNext and is closed exactly once.
        unsafe {
            EvtClose(handle);
        }
    }
}

fn render_event_xml(handle: EVT_HANDLE) -> Result<String, u32> {
    let mut used: u32 = 0;
    let mut property_count: u32 = 0;
    // First call discovers the required buffer size.
    // SAFETY: null buffer with zero size is the documented sizing call.
    let ok = unsafe {
        EvtRender(
            0,
            handle,
            EvtRenderEventXml,
            0,
            std::ptr::null_mut(),
            &mut used,
            &mut property_count,
        )
    };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if code != ERROR_INSUFFICIENT_BUFFER {
            return Err(code);
        }
    }
    let byte_len = usize::try_from(used).unwrap_or(0);
    if byte_len == 0 || byte_len > MAX_EVENT_XML_BYTES {
        return Err(ERROR_INSUFFICIENT_BUFFER);
    }
    let unit_len = byte_len.div_ceil(2);
    let mut buffer: Vec<u16> = vec![0; unit_len];
    let buffer_bytes = u32::try_from(buffer.len() * 2).unwrap_or(0);
    let mut used_after: u32 = 0;
    // SAFETY: buffer is writable for buffer_bytes bytes.
    let ok = unsafe {
        EvtRender(
            0,
            handle,
            EvtRenderEventXml,
            buffer_bytes,
            buffer.as_mut_ptr().cast(),
            &mut used_after,
            &mut property_count,
        )
    };
    if ok == 0 {
        return Err(unsafe { GetLastError() });
    }
    let units = usize::try_from(used_after)
        .unwrap_or(0)
        .div_ceil(2)
        .min(buffer.len());
    let len = buffer[..units]
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(units);
    Ok(String::from_utf16_lossy(&buffer[..len]))
}

/// Parse a rendered Windows Security event XML document into a normalized auth
/// event, or `None` when the event is not one of the tracked IDs.
pub(crate) fn parse_security_event_xml(
    xml: &str,
    fallback_time: DateTime<Utc>,
) -> Option<AuthEvent> {
    let event_id: u32 = extract_element_text(xml, "EventID")?.trim().parse().ok()?;
    let kind = match event_id {
        4625 => AuthEventKind::FailedLogin,
        4624 => AuthEventKind::SuccessfulLogin,
        4740 => AuthEventKind::AccountLockout,
        _ => return None,
    };
    let timestamp = extract_time_created(xml)
        .and_then(|raw| DateTime::parse_from_rfc3339(&raw).ok())
        .map(|parsed| {
            use chrono::SubsecRound;
            parsed.with_timezone(&Utc).trunc_subsecs(3)
        })
        .unwrap_or(fallback_time);

    let account =
        extract_data_value(xml, "TargetUserName").and_then(|value| clean_auth_value(&value, 128));
    let source_ip =
        extract_data_value(xml, "IpAddress").and_then(|value| clean_auth_value(&value, 64));
    let logon_type =
        extract_data_value(xml, "LogonType").and_then(|value| value.trim().parse::<u32>().ok());

    let summary = match kind {
        AuthEventKind::FailedLogin => "Failed logon (event 4625)".to_owned(),
        AuthEventKind::SuccessfulLogin => "Successful logon (event 4624)".to_owned(),
        AuthEventKind::AccountLockout => "Account lockout (event 4740)".to_owned(),
        AuthEventKind::Other => format!("Security event {event_id}"),
    };

    Some(AuthEvent {
        timestamp,
        event_id,
        kind,
        source: "Security".to_owned(),
        account,
        source_ip,
        logon_type,
        summary,
    })
}

fn clean_auth_value(value: &str, max_chars: usize) -> Option<String> {
    let cleaned = clean_text(&decode_xml_entities(value), max_chars);
    if cleaned.is_empty() || cleaned == "-" {
        None
    } else {
        Some(cleaned)
    }
}

fn extract_time_created(xml: &str) -> Option<String> {
    let start = xml.find("<TimeCreated")?;
    let rest = &xml[start..];
    let end = rest.find('>').map(|index| index + 1).unwrap_or(rest.len());
    let tag = &rest[..end];
    extract_attribute(tag, "SystemTime")
}

fn extract_data_value(xml: &str, name: &str) -> Option<String> {
    let mut search_from = 0usize;
    while let Some(relative) = xml[search_from..].find("<Data") {
        let start = search_from + relative;
        let rest = &xml[start..];
        let tag_end = rest.find('>')?;
        let tag = &rest[..=tag_end];
        let name_matches = extract_attribute(tag, "Name").is_some_and(|value| value == name);
        if name_matches {
            let value_start = start + tag_end + 1;
            let close = xml[value_start..].find("</Data>")?;
            let raw = &xml[value_start..value_start + close];
            return Some(raw.to_owned());
        }
        search_from = start + tag_end + 1;
        if search_from >= xml.len() {
            break;
        }
    }
    None
}

fn extract_element_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].to_owned())
}

fn extract_attribute(tag: &str, attribute: &str) -> Option<String> {
    let mut search_from = 0usize;
    while let Some(relative) = tag[search_from..].find(attribute) {
        let start = search_from + relative;
        // Require a tag boundary before the attribute name.
        let boundary_ok = start == 0
            || tag[..start]
                .chars()
                .next_back()
                .is_some_and(|ch| ch.is_whitespace());
        let after = &tag[start + attribute.len()..];
        let after = after.trim_start();
        if boundary_ok {
            if let Some(after_eq) = after.strip_prefix('=') {
                let after_eq = after_eq.trim_start();
                let quote = after_eq.chars().next()?;
                if quote == '\'' || quote == '"' {
                    let value_start = 1;
                    let value_end = after_eq[value_start..].find(quote)? + value_start;
                    return Some(after_eq[value_start..value_end].to_owned());
                }
            }
        }
        search_from = start + attribute.len();
        if search_from >= tag.len() {
            break;
        }
    }
    None
}

fn decode_xml_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(index) = rest.find('&') {
        out.push_str(&rest[..index]);
        let after = &rest[index + 1..];
        if let Some(end) = after.find(';').filter(|end| *end <= 10) {
            let entity = &after[..end];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[end + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn wide_null(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

// ---------------------------------------------------------------------------
// Firewall profile state (read-only registry)
// ---------------------------------------------------------------------------

pub(super) fn collect_firewall() -> CollectorOutput<FirewallSnapshot> {
    let profiles = [
        (FirewallProfileKind::Domain, "DomainProfile", "Domain"),
        (FirewallProfileKind::Private, "StandardProfile", "Private"),
        (FirewallProfileKind::Public, "PublicProfile", "Public"),
    ];

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut data = FirewallSnapshot::default();
    let mut errors = Vec::new();
    let mut successful = 0usize;
    let mut all_failures_permission = true;

    for (kind, subkey, label) in profiles {
        let path = format!(r"{FIREWALL_POLICY_KEY}\{subkey}");
        match hklm.open_subkey_with_flags(&path, KEY_READ | KEY_WOW64_64KEY) {
            Ok(key) => match key.get_value::<u32, _>("EnableFirewall") {
                Ok(value) => {
                    successful += 1;
                    data.profiles.push(FirewallProfile {
                        profile: kind,
                        enabled: Some(value != 0),
                    });
                }
                Err(err) => {
                    if err.kind() != ErrorKind::PermissionDenied {
                        all_failures_permission = false;
                    }
                    errors.push(CollectorError::new(
                        registry_error_code(&err),
                        format!("{label} firewall profile EnableFirewall could not be read: {err}"),
                    ));
                    data.profiles.push(FirewallProfile {
                        profile: kind,
                        enabled: None,
                    });
                }
            },
            Err(err) => {
                if err.kind() != ErrorKind::PermissionDenied {
                    all_failures_permission = false;
                }
                errors.push(CollectorError::new(
                    registry_error_code(&err),
                    format!("{label} firewall profile key could not be opened: {err}"),
                ));
                data.profiles.push(FirewallProfile {
                    profile: kind,
                    enabled: None,
                });
            }
        }
    }

    // Rule metadata is enumerated read-only through a bounded netsh dump;
    // profiles come from the registry above.
    let rules = super::firewall::collect_firewall_rules();
    data.rules = rules.rules;
    data.rules_complete = rules.complete;
    for (code, summary) in rules.errors {
        errors.push(CollectorError::new(&code, summary));
    }

    let status = if successful == 0 {
        if all_failures_permission {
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
        data,
        errors,
    }
}

fn registry_error_code(err: &std::io::Error) -> &'static str {
    if err.kind() == ErrorKind::PermissionDenied {
        "permission_required"
    } else {
        "registry_error"
    }
}

// ---------------------------------------------------------------------------
// Critical service state (SCM read-only query)
// ---------------------------------------------------------------------------

struct ScHandle(*mut core::ffi::c_void);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: handle came from a successful SCM open call.
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

struct ServiceHandle(*mut core::ffi::c_void);

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        // SAFETY: handle came from a successful OpenServiceW call.
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

pub(super) fn collect_services() -> CollectorOutput<Vec<ServiceState>> {
    // SAFETY: null machine/database names request the local service control manager.
    let manager = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        let code = unsafe { GetLastError() };
        let _ = code;
        return if code == ERROR_ACCESS_DENIED {
            CollectorOutput::permission_required(
                "permission_required",
                "opening the Windows Service Control Manager requires access that was denied",
            )
        } else {
            CollectorOutput::failed(
                "service_manager_unavailable",
                format!("OpenSCManagerW failed with Windows error {code}"),
            )
        };
    }
    let manager = ScHandle(manager);

    let mut states = Vec::with_capacity(CRITICAL_SERVICES.len());
    let mut errors = Vec::new();
    let mut readable = 0usize;
    let mut all_errors_permission = true;

    for name in CRITICAL_SERVICES {
        let wide = wide_null(name);
        // SAFETY: manager is valid and wide is NUL-terminated.
        let service = unsafe { OpenServiceW(manager.0, wide.as_ptr(), SERVICE_QUERY_STATUS) };
        if service.is_null() {
            let code = unsafe { GetLastError() };
            if code == ERROR_SERVICE_DOES_NOT_EXIST {
                readable += 1;
                states.push(ServiceState {
                    name: (*name).to_owned(),
                    display_name: None,
                    state: ServiceRunState::NotInstalled,
                    is_critical: true,
                });
            } else {
                if code != ERROR_ACCESS_DENIED {
                    all_errors_permission = false;
                }
                errors.push(CollectorError::new(
                    if code == ERROR_ACCESS_DENIED {
                        "permission_required"
                    } else {
                        "service_query_failed"
                    },
                    format!("opening service {name} failed with Windows error {code}"),
                ));
                states.push(ServiceState {
                    name: (*name).to_owned(),
                    display_name: None,
                    state: ServiceRunState::Unknown,
                    is_critical: true,
                });
            }
            continue;
        }
        let service = ServiceHandle(service);

        let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
        let mut needed: u32 = 0;
        // SAFETY: status is valid for writes and its exact byte size is passed.
        let ok = unsafe {
            QueryServiceStatusEx(
                service.0,
                SC_STATUS_PROCESS_INFO,
                (&mut status as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code != ERROR_ACCESS_DENIED {
                all_errors_permission = false;
            }
            errors.push(CollectorError::new(
                if code == ERROR_ACCESS_DENIED {
                    "permission_required"
                } else {
                    "service_status_failed"
                },
                format!("querying service {name} status failed with Windows error {code}"),
            ));
            states.push(ServiceState {
                name: (*name).to_owned(),
                display_name: None,
                state: ServiceRunState::Unknown,
                is_critical: true,
            });
        } else {
            readable += 1;
            states.push(ServiceState {
                name: (*name).to_owned(),
                display_name: None,
                state: ServiceRunState::from_windows(status.dwCurrentState),
                is_critical: true,
            });
        }
    }

    let status = if readable == CRITICAL_SERVICES.len() && errors.is_empty() {
        CollectorStatus::Success
    } else if readable == 0 {
        if all_errors_permission {
            CollectorStatus::PermissionRequired
        } else {
            CollectorStatus::Failed
        }
    } else {
        CollectorStatus::Partial
    };

    CollectorOutput {
        status,
        data: states,
        errors,
    }
}

// ---------------------------------------------------------------------------
// Best-effort Defender status (registry, read-only)
// ---------------------------------------------------------------------------

pub(super) fn collect_defender() -> CollectorOutput<DefenderStatus> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut status = DefenderStatus::default();
    let mut errors = Vec::new();
    let mut permission_denied = false;
    let mut registry_errors = 0usize;

    status.real_time_protection_enabled = read_inverted_flag(
        &hklm,
        &[
            r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
            r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
        ],
        "DisableRealtimeMonitoring",
        &mut errors,
        &mut permission_denied,
        &mut registry_errors,
    );
    status.antimalware_enabled = read_inverted_flag(
        &hklm,
        &[
            r"SOFTWARE\Microsoft\Windows Defender",
            r"SOFTWARE\Policies\Microsoft\Windows Defender",
        ],
        "DisableAntiSpyware",
        &mut errors,
        &mut permission_denied,
        &mut registry_errors,
    );
    status.signature_age_days = read_signature_age(&hklm);

    let any_value = status.antimalware_enabled.is_some()
        || status.real_time_protection_enabled.is_some()
        || status.signature_age_days.is_some();
    if any_value && errors.is_empty() {
        CollectorOutput::success(status)
    } else if any_value {
        CollectorOutput::partial(status, errors)
    } else if permission_denied {
        CollectorOutput::permission_required(
            "permission_required",
            "Windows Defender status values could not be read: access denied",
        )
    } else if registry_errors > 0 {
        CollectorOutput::partial(
            status,
            vec![CollectorError::new(
                "defender_status_unavailable",
                "Windows Defender status values could not be read from the registry; status is incomplete",
            )],
        )
    } else {
        CollectorOutput::unsupported(
            "Windows Defender status telemetry is not present on this host (no readable Defender registry state); Defender coverage is unavailable rather than clean",
        )
    }
}

/// Read a registry DWORD that disables a Defender feature (0 means enabled).
///
/// Multiple candidate subkeys are tried in order. Missing keys do not produce
/// errors; permission and unexpected registry failures are recorded.
fn read_inverted_flag(
    hklm: &RegKey,
    subkeys: &[&str],
    value: &str,
    errors: &mut Vec<CollectorError>,
    permission_denied: &mut bool,
    registry_errors: &mut usize,
) -> Option<bool> {
    for subkey in subkeys {
        match hklm.open_subkey_with_flags(subkey, KEY_READ | KEY_WOW64_64KEY) {
            Ok(key) => match key.get_value::<u32, _>(value) {
                Ok(raw) => return Some(raw == 0),
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => {
                    if err.kind() == ErrorKind::PermissionDenied {
                        *permission_denied = true;
                    } else {
                        *registry_errors += 1;
                    }
                    errors.push(CollectorError::new(
                        registry_error_code(&err),
                        format!("Defender status value `{value}` could not be read: {err}"),
                    ));
                    return None;
                }
            },
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                if err.kind() == ErrorKind::PermissionDenied {
                    *permission_denied = true;
                } else {
                    *registry_errors += 1;
                }
                errors.push(CollectorError::new(
                    registry_error_code(&err),
                    format!("Defender status key `{subkey}` could not be opened: {err}"),
                ));
                return None;
            }
        }
    }
    None
}

/// Best-effort signature age from the known signature-update value names.
fn read_signature_age(hklm: &RegKey) -> Option<u32> {
    let subkeys = [
        r"SOFTWARE\Microsoft\Windows Defender\Signature Updates",
        r"SOFTWARE\Policies\Microsoft\Windows Defender\Signature Updates",
    ];
    let names = ["AVSignatureAge", "ASSignatureAge"];
    for subkey in subkeys {
        let Ok(key) = hklm.open_subkey_with_flags(subkey, KEY_READ | KEY_WOW64_64KEY) else {
            continue;
        };
        for name in names {
            if let Ok(value) = key.get_value::<u32, _>(name) {
                return Some(value);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn fixed_time() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5)
            .single()
            .expect("valid time")
    }

    const FAILED_XML: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><TimeCreated SystemTime='2026-01-02T03:04:06.1234567Z'/><EventRecordID>100</EventRecordID></System><EventData><Data Name='TargetUserName'>alice</Data><Data Name='TargetDomainName'>CORP</Data><Data Name='LogonType'>3</Data><Data Name='IpAddress'>192.168.1.50</Data></EventData></Event>"#;

    const SUCCESS_XML: &str = "<Event><System><EventID>4624</EventID><TimeCreated SystemTime='2026-01-02T03:05:00Z'/></System><EventData><Data Name=\"TargetUserName\">bob</Data><Data Name=\"LogonType\">10</Data><Data Name=\"IpAddress\">203.0.113.9</Data></EventData></Event>";

    #[test]
    fn parses_failed_logon_fixture() {
        let event = parse_security_event_xml(FAILED_XML, fixed_time()).expect("parsed");
        assert_eq!(event.event_id, 4625);
        assert_eq!(event.kind, AuthEventKind::FailedLogin);
        assert_eq!(event.account.as_deref(), Some("alice"));
        assert_eq!(event.source_ip.as_deref(), Some("192.168.1.50"));
        assert_eq!(event.logon_type, Some(3));
        assert_eq!(
            event.timestamp,
            fixed_time() + chrono::Duration::milliseconds(1123)
        );
    }

    #[test]
    fn parses_successful_logon_with_double_quotes() {
        let event = parse_security_event_xml(SUCCESS_XML, fixed_time()).expect("parsed");
        assert_eq!(event.kind, AuthEventKind::SuccessfulLogin);
        assert_eq!(event.account.as_deref(), Some("bob"));
        assert_eq!(event.logon_type, Some(10));
        assert_eq!(
            event.timestamp,
            fixed_time() + chrono::Duration::seconds(55)
        );
    }

    #[test]
    fn parses_lockout_and_ignores_untracked_ids() {
        let lockout = "<Event><System><EventID>4740</EventID></System><EventData><Data Name='TargetUserName'>carol</Data></EventData></Event>";
        let event = parse_security_event_xml(lockout, fixed_time()).expect("parsed");
        assert_eq!(event.kind, AuthEventKind::AccountLockout);
        assert_eq!(event.timestamp, fixed_time());

        let other = "<Event><System><EventID>4688</EventID></System><EventData><Data Name='TargetUserName'>x</Data></EventData></Event>";
        assert!(parse_security_event_xml(other, fixed_time()).is_none());
    }

    #[test]
    fn decodes_entities_and_drops_dash_values() {
        let xml = "<Event><System><EventID>4625</EventID></System><EventData><Data Name='TargetUserName'>A&amp;B &lt;admin&gt; &#x41;</Data><Data Name='IpAddress'>-</Data></EventData></Event>";
        let event = parse_security_event_xml(xml, fixed_time()).expect("parsed");
        assert_eq!(event.account.as_deref(), Some("A&B <admin> A"));
        assert_eq!(event.source_ip, None);
    }

    #[test]
    fn hostile_event_fields_are_bounded_and_sanitized() {
        let name = format!("{}\n<script>", "x".repeat(400));
        let xml = format!(
            "<Event><System><EventID>4625</EventID></System><EventData><Data Name='TargetUserName'>{name}</Data></EventData></Event>"
        );
        let event = parse_security_event_xml(&xml, fixed_time()).expect("parsed");
        let account = event.account.expect("account");
        assert!(account.chars().count() <= 128);
        assert!(!account.contains('\n'));
    }

    #[test]
    fn malformed_xml_does_not_panic() {
        for xml in [
            "",
            "<Event>",
            "<Event><System><EventID>x</EventID>",
            "<Data Name='TargetUserName'>unterminated",
        ] {
            assert!(parse_security_event_xml(xml, fixed_time()).is_none());
        }
    }

    #[test]
    fn event_payload_noise_is_ignored() {
        let xml = "<Event><System><EventID>4625</EventID></System><EventData><Data Name='SubjectUserName'>system</Data><Data Name='TargetUserName'>dave</Data><Data Name='KeyLength'>0</Data></EventData></Event>";
        let event = parse_security_event_xml(xml, fixed_time()).expect("parsed");
        assert_eq!(event.account.as_deref(), Some("dave"));
        assert_eq!(event.source_ip, None);
        assert_eq!(event.logon_type, None);
    }
}
