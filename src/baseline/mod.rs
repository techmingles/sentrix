//! Baseline creation, explicit approvals, and suppression management.
//!
//! Baselines are never created from incomplete telemetry. Initial baselines
//! can also be established automatically by the scan engine on the first
//! successful full collection; these helpers expose the same operations for
//! explicit CLI use and always record audit events in SQLite.

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{Value, json};

use crate::error::SentinelError;
use crate::model::{CollectorStatus, FirewallRuleAction, FirewallRuleDirection};
use crate::storage::{StorageError, Store};

/// Baseline kind for listening sockets.
pub const SOCKET_KIND: &str = "socket";
/// Baseline kind for permissive inbound firewall rules.
pub const FIREWALL_RULE_KIND: &str = "firewall_rule";
/// Maximum accepted JSON metadata length for explicit approvals.
const MAX_APPROVAL_VALUE_BYTES: usize = 8192;

/// Baseline subsystem status (implemented).
pub fn status() -> CollectorStatus {
    CollectorStatus::Success
}

/// Summary of one baseline creation attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineCreateReport {
    /// Baseline kind.
    pub kind: String,
    /// Number of eligible entities observed in this collection.
    pub observed: usize,
    /// Number of entries newly inserted (existing entries are never overwritten).
    pub inserted: usize,
    /// Whether an approved baseline of this kind already existed before creation.
    pub already_existed: bool,
}

/// Parse a baseline kind label. Accepts `socket`, `firewall_rule`, or `all`.
pub fn normalize_kind(kind: &str) -> Result<Vec<&'static str>, StorageError> {
    match kind.trim().to_ascii_lowercase().as_str() {
        "socket" | "sockets" => Ok(vec![SOCKET_KIND]),
        "firewall_rule" | "firewall-rule" | "firewall" | "firewall_rules" => {
            Ok(vec![FIREWALL_RULE_KIND])
        }
        "all" => Ok(vec![SOCKET_KIND, FIREWALL_RULE_KIND]),
        other => Err(StorageError::InvalidInput(format!(
            "unknown baseline kind `{other}`; expected socket, firewall_rule, or all"
        ))),
    }
}

/// Create an initial baseline for `kind` from current host observations.
///
/// - `socket`: collects listening sockets; requires a fully successful collector.
/// - `firewall_rule`: collects firewall rules; requires a fully successful
///   collector with complete rule enumeration. On Windows rule enumeration is
///   not available, so this returns an explicit error instead of creating a
///   misleading baseline.
pub fn create_initial_baseline(
    store: &mut Store,
    kind: &str,
    now: DateTime<Utc>,
) -> Result<BaselineCreateReport, SentinelError> {
    match kind {
        SOCKET_KIND => create_socket_baseline(store, now),
        FIREWALL_RULE_KIND => create_firewall_baseline(store, now),
        other => Err(
            StorageError::InvalidInput(format!("unknown single baseline kind `{other}`")).into(),
        ),
    }
}

fn create_socket_baseline(
    store: &mut Store,
    now: DateTime<Utc>,
) -> Result<BaselineCreateReport, SentinelError> {
    let collector = crate::platform::socket_collector();
    let output = collector.collect_sockets();
    if output.status != CollectorStatus::Success {
        let detail = output
            .errors
            .iter()
            .map(|error| format!("{}: {}", error.code, error.summary))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(StorageError::InvalidInput(format!(
            "socket collection was not fully successful ({}); refusing to create a baseline from incomplete telemetry{}",
            output.status.as_str(),
            if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            }
        ))
        .into());
    }
    let entries: Vec<(String, Value)> = output
        .data
        .iter()
        .filter(|socket| socket.is_listening)
        .map(|socket| {
            (
                socket.entity_key(),
                json!({
                    "protocol": socket.protocol.as_str(),
                    "local_address": socket.local_address.to_string(),
                    "local_port": socket.local_port,
                    "process_name": socket.process_name,
                    "pid_informational": socket.pid,
                    "bind_scope": socket.bind_scope().as_str(),
                }),
            )
        })
        .collect();
    let already_existed = store.baseline_exists(SOCKET_KIND)?;
    let observed = entries.len();
    let inserted = store.create_initial_baseline(SOCKET_KIND, &entries, "initial_baseline", now)?;
    Ok(BaselineCreateReport {
        kind: SOCKET_KIND.to_owned(),
        observed,
        inserted,
        already_existed,
    })
}

fn create_firewall_baseline(
    store: &mut Store,
    now: DateTime<Utc>,
) -> Result<BaselineCreateReport, SentinelError> {
    let collector = crate::platform::security_collector();
    let output = collector.collect_firewall();
    if output.status != CollectorStatus::Success {
        let detail = output
            .errors
            .iter()
            .map(|error| format!("{}: {}", error.code, error.summary))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(StorageError::InvalidInput(format!(
            "firewall collection was not fully successful ({}); refusing to create a baseline from incomplete telemetry{}",
            output.status.as_str(),
            if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            }
        ))
        .into());
    }
    if !output.data.rules_complete {
        let detail = output
            .errors
            .iter()
            .map(|error| format!("{}: {}", error.code, error.summary))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(StorageError::InvalidInput(format!(
            "firewall rule enumeration is incomplete on this host; refusing to create a firewall baseline{}",
            if detail.is_empty() {
                String::new()
            } else {
                format!(" ({detail})")
            }
        ))
        .into());
    }
    let entries: Vec<(String, Value)> = output
        .data
        .rules
        .iter()
        .filter(|rule| {
            rule.enabled
                && rule.direction == FirewallRuleDirection::Inbound
                && rule.action == FirewallRuleAction::Allow
        })
        .map(|rule| {
            (
                format!("firewall_rule|{}", rule.name),
                json!({
                    "display_name": rule.display_name,
                    "profiles": rule.profiles.iter().map(|profile| profile.as_str()).collect::<Vec<_>>(),
                    "local_ports": rule.local_ports,
                    "protocol": rule.protocol,
                    "program": rule.program,
                }),
            )
        })
        .collect();
    let already_existed = store.baseline_exists(FIREWALL_RULE_KIND)?;
    let observed = entries.len();
    let inserted =
        store.create_initial_baseline(FIREWALL_RULE_KIND, &entries, "initial_baseline", now)?;
    Ok(BaselineCreateReport {
        kind: FIREWALL_RULE_KIND.to_owned(),
        observed,
        inserted,
        already_existed,
    })
}

/// Derive baseline metadata for an explicit approval when the caller did not
/// provide JSON metadata.
pub fn approval_value(
    kind: &str,
    entity_key: &str,
    value_json: Option<&str>,
) -> Result<Value, StorageError> {
    if let Some(raw) = value_json {
        if raw.len() > MAX_APPROVAL_VALUE_BYTES {
            return Err(StorageError::InvalidInput(format!(
                "approval metadata exceeds {MAX_APPROVAL_VALUE_BYTES} bytes"
            )));
        }
        let parsed: Value = serde_json::from_str(raw).map_err(|err| {
            StorageError::InvalidInput(format!("approval metadata is not valid JSON: {err}"))
        })?;
        if !parsed.is_object() {
            return Err(StorageError::InvalidInput(
                "approval metadata must be a JSON object".to_owned(),
            ));
        }
        return Ok(parsed);
    }
    match kind {
        SOCKET_KIND => {
            let (protocol, endpoint) = entity_key.split_once('|').ok_or_else(|| {
                StorageError::InvalidInput(
                    "socket baseline key must look like `tcp|ADDRESS:PORT`".to_owned(),
                )
            })?;
            if protocol != "tcp" && protocol != "udp" {
                return Err(StorageError::InvalidInput(
                    "socket baseline protocol must be `tcp` or `udp`".to_owned(),
                ));
            }
            let (address, port) = endpoint.rsplit_once(':').ok_or_else(|| {
                StorageError::InvalidInput(
                    "socket baseline key must include an address and port".to_owned(),
                )
            })?;
            let port: u16 = port.parse().map_err(|_| {
                StorageError::InvalidInput("socket baseline port is not valid".to_owned())
            })?;
            // Validate address syntax (IPv4 or IPv6, brackets optional).
            let trimmed = address.trim_start_matches('[').trim_end_matches(']');
            trimmed.parse::<std::net::IpAddr>().map_err(|_| {
                StorageError::InvalidInput("socket baseline address is not a valid IP".to_owned())
            })?;
            Ok(json!({
                "protocol": protocol,
                "local_address": trimmed,
                "local_port": port,
                "approved_via": "cli_explicit_approval",
            }))
        }
        FIREWALL_RULE_KIND => {
            let name = entity_key
                .strip_prefix("firewall_rule|")
                .unwrap_or(entity_key)
                .trim();
            if name.is_empty() {
                return Err(StorageError::InvalidInput(
                    "firewall rule baseline key must include a rule name".to_owned(),
                ));
            }
            Ok(json!({
                "name": name,
                "approved_via": "cli_explicit_approval",
            }))
        }
        _ => Ok(json!({
            "entity_key": entity_key,
            "approved_via": "cli_explicit_approval",
        })),
    }
}

/// Explicitly approve one baseline entry. `kind` may be `socket`,
/// `firewall_rule`, or any custom baseline kind.
pub fn approve(
    store: &mut Store,
    kind: &str,
    entity_key: &str,
    value_json: Option<&str>,
    reason: &str,
    now: DateTime<Utc>,
) -> Result<(), SentinelError> {
    let kind = kind.trim();
    if kind.is_empty() {
        return Err(
            StorageError::InvalidInput("baseline kind must not be empty".to_owned()).into(),
        );
    }
    let value = approval_value(kind, entity_key, value_json)?;
    store.approve_baseline(kind, entity_key, &value, reason, now)?;
    Ok(())
}

/// Parse a suppression expiry: an RFC 3339 timestamp with offset, or a
/// relative duration such as `24h` or `7d` measured from `now`.
pub fn parse_expiry(raw: &str, now: DateTime<Utc>) -> Result<DateTime<Utc>, StorageError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(StorageError::InvalidInput(
            "suppression expiry must not be empty".to_owned(),
        ));
    }
    let parsed = if let Ok(datetime) = DateTime::parse_from_rfc3339(raw) {
        datetime.with_timezone(&Utc)
    } else {
        let (digits, unit) = raw.split_at(raw.len().saturating_sub(1));
        let amount: i64 = digits.parse().map_err(|_| {
            StorageError::InvalidInput(
                "expiry must be an RFC 3339 timestamp or a relative duration like 24h or 7d"
                    .to_owned(),
            )
        })?;
        if amount <= 0 {
            return Err(StorageError::InvalidInput(
                "expiry duration must be positive".to_owned(),
            ));
        }
        let duration = match unit {
            "h" => ChronoDuration::hours(amount),
            "d" => ChronoDuration::days(amount),
            _ => {
                return Err(StorageError::InvalidInput(
                    "expiry duration unit must be `h` or `d`".to_owned(),
                ));
            }
        };
        now.checked_add_signed(duration)
            .ok_or_else(|| StorageError::InvalidInput("expiry is out of range".to_owned()))?
    };
    if parsed <= now {
        return Err(StorageError::InvalidInput(
            "suppression expiry must be in the future".to_owned(),
        ));
    }
    Ok(parsed)
}

/// Add or update a suppression with a required reason and optional expiry.
/// Returns the number of currently active findings marked suppressed.
pub fn suppress(
    store: &mut Store,
    rule_id: &str,
    entity_key: &str,
    reason: &str,
    expires: Option<&str>,
    now: DateTime<Utc>,
) -> Result<usize, SentinelError> {
    let expires_at = match expires {
        Some(raw) => Some(parse_expiry(raw, now)?),
        None => None,
    };
    Ok(store.add_suppression(rule_id, entity_key, reason, expires_at, now)?)
}

/// Remove a suppression rule. Returns whether a row was removed.
pub fn unsuppress(
    store: &mut Store,
    rule_id: &str,
    entity_key: &str,
    now: DateTime<Utc>,
) -> Result<bool, SentinelError> {
    Ok(store.remove_suppression(rule_id, entity_key, now)?)
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    fn fixed_now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).single().unwrap()
    }

    #[test]
    fn baseline_module_reports_implemented_status() {
        assert_eq!(status(), CollectorStatus::Success);
    }

    #[test]
    fn kind_normalization_accepts_aliases_and_rejects_unknown() {
        assert_eq!(normalize_kind("socket").unwrap(), vec![SOCKET_KIND]);
        assert_eq!(
            normalize_kind("all").unwrap(),
            vec![SOCKET_KIND, FIREWALL_RULE_KIND]
        );
        assert_eq!(
            normalize_kind("firewall").unwrap(),
            vec![FIREWALL_RULE_KIND]
        );
        assert!(normalize_kind("services").is_err());
    }

    #[test]
    fn approval_value_derives_socket_and_firewall_metadata_safely() {
        let socket = approval_value("socket", "tcp|0.0.0.0:8080", None).unwrap();
        assert_eq!(socket["protocol"], "tcp");
        assert_eq!(socket["local_address"], "0.0.0.0");
        assert_eq!(socket["local_port"], 8080);

        let ipv6 = approval_value("socket", "tcp|[::1]:8080", None).unwrap();
        assert_eq!(ipv6["local_address"], "::1");

        assert!(approval_value("socket", "tcp|not-an-ip:8080", None).is_err());
        assert!(approval_value("socket", "icmp|127.0.0.1:1", None).is_err());
        assert!(approval_value("socket", "bad-key", None).is_err());

        let rule = approval_value("firewall_rule", "firewall_rule|Allow-Web", None).unwrap();
        assert_eq!(rule["name"], "Allow-Web");

        let custom = approval_value("service", "anything", Some("{\"note\":\"ok\"}")).unwrap();
        assert_eq!(custom["note"], "ok");
        assert!(approval_value("service", "anything", Some("[1,2]")).is_err());
        assert!(approval_value("service", "anything", Some("not-json")).is_err());
    }

    #[test]
    fn expiry_parses_absolute_and_relative_values_and_rejects_past() {
        let now = fixed_now();
        let absolute = parse_expiry("2026-01-03T00:00:00Z", now).unwrap();
        assert_eq!(absolute.to_rfc3339(), "2026-01-03T00:00:00+00:00");
        let relative = parse_expiry("24h", now).unwrap();
        assert_eq!(relative, now + ChronoDuration::hours(24));
        let days = parse_expiry("7d", now).unwrap();
        assert_eq!(days, now + ChronoDuration::days(7));
        assert!(parse_expiry("0h", now).is_err());
        assert!(parse_expiry("-1h", now).is_err());
        assert!(parse_expiry("30m", now).is_err());
        assert!(parse_expiry("2026-01-01T00:00:00Z", now).is_err());
        assert!(parse_expiry("", now).is_err());
    }

    #[test]
    fn approval_and_suppression_operations_write_audit_events() {
        let now = fixed_now();
        let mut store = Store::open_in_memory().unwrap();
        approve(
            &mut store,
            "socket",
            "tcp|0.0.0.0:8443",
            None,
            "expected local service",
            now,
        )
        .unwrap();
        assert!(store.baseline_exists("socket").unwrap());
        assert_eq!(
            store.baseline_entries("socket").unwrap()[0].source,
            "user_approval"
        );
        let suppressed = suppress(
            &mut store,
            "NET-002",
            "tcp|0.0.0.0:8443",
            "accepted risk for test window",
            Some("24h"),
            now,
        )
        .unwrap();
        assert_eq!(suppressed, 0);
        let active = store.suppressions(false, now).unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].rule_id, "NET-002");
        assert!(
            store
                .active_suppression("NET-002", "tcp|0.0.0.0:8443", now)
                .unwrap()
                .is_some()
        );
        assert!(unsuppress(&mut store, "NET-002", "tcp|0.0.0.0:8443", now).unwrap());
        assert!(!unsuppress(&mut store, "NET-002", "tcp|0.0.0.0:8443", now).unwrap());
        let audit = store.audit_entries(20).unwrap();
        let types: Vec<&str> = audit
            .iter()
            .map(|entry| entry.event_type.as_str())
            .collect();
        assert!(types.contains(&"baseline_approved"));
        assert!(types.contains(&"suppression_added"));
        assert!(types.contains(&"suppression_removed"));
    }

    #[test]
    fn suppression_requires_reason_and_future_expiry() {
        let now = fixed_now();
        let mut store = Store::open_in_memory().unwrap();
        assert!(suppress(&mut store, "NET-002", "tcp|0.0.0.0:80", "  ", None, now).is_err());
        assert!(
            suppress(
                &mut store,
                "NET-002",
                "tcp|0.0.0.0:80",
                "reason",
                Some("2020-01-01T00:00:00Z"),
                now
            )
            .is_err()
        );
    }
}
