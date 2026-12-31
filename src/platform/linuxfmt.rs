//! Pure parsers for Linux telemetry file formats.
//!
//! This module compiles on every target so its parsers run under unit tests
//! on any development host; filesystem access that touches `/proc` or
//! `/var/log` stays behind the Linux platform modules. Everything here is
//! read-only format interpretation with no OS calls.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use chrono::{DateTime, Datelike, NaiveDate, NaiveTime, Utc};

use crate::model::{
    AuthEvent, AuthEventKind, FirewallRule, FirewallRuleAction, FirewallRuleDirection,
    LINUX_CRITICAL_SERVICES, ServiceRunState, ServiceState, SocketEntry, SocketProtocol,
    SocketState, clean_text,
};

/// Maximum socket rows retained across all tables.
pub const MAX_SOCKET_ENTRIES: usize = 8192;
/// Maximum bytes accepted from one `/proc/net` table file.
pub const MAX_TABLE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum bytes read from one log or rule file.
pub const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum auth events retained per collection (most recent kept).
pub const MAX_AUTH_EVENTS: usize = 128;

/// Which `/proc/net` table a parse call interprets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcNetTable {
    /// `/proc/net/tcp`.
    Tcp,
    /// `/proc/net/tcp6`.
    Tcp6,
    /// `/proc/net/udp`.
    Udp,
    /// `/proc/net/udp6`.
    Udp6,
}

impl ProcNetTable {
    /// File name inside `/proc/net`.
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Tcp6 => "tcp6",
            Self::Udp => "udp",
            Self::Udp6 => "udp6",
        }
    }

    /// Human label used in collector errors.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Tcp => "IPv4 TCP",
            Self::Tcp6 => "IPv6 TCP",
            Self::Udp => "IPv4 UDP",
            Self::Udp6 => "IPv6 UDP",
        }
    }

    /// Transport protocol of the table.
    pub const fn protocol(self) -> SocketProtocol {
        match self {
            Self::Tcp | Self::Tcp6 => SocketProtocol::Tcp,
            Self::Udp | Self::Udp6 => SocketProtocol::Udp,
        }
    }

    /// Whether the table describes UDP endpoints.
    pub const fn is_udp(self) -> bool {
        matches!(self, Self::Udp | Self::Udp6)
    }
}

/// One parsed `/proc/net` socket row before ownership attribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSocketRow {
    /// Transport protocol.
    pub protocol: SocketProtocol,
    /// Local bind address.
    pub local_address: IpAddr,
    /// Local port.
    pub local_port: u16,
    /// Remote endpoint for connected TCP sockets.
    pub remote: Option<(IpAddr, u16)>,
    /// Normalized connection state.
    pub state: SocketState,
    /// Whether the endpoint listens/accepts inbound traffic.
    pub is_listening: bool,
    /// Kernel socket inode used for PID attribution.
    pub inode: u64,
}

/// Parse one `/proc/net/{tcp,tcp6,udp,udp6}` table.
pub fn parse_proc_net_table(
    kind: ProcNetTable,
    content: &str,
) -> Result<Vec<ParsedSocketRow>, String> {
    let mut rows = Vec::new();
    let mut saw_data = false;
    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("sl") && line.contains("local_address") {
            continue;
        }
        saw_data = true;
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 10 {
            return Err(format!(
                "{} row has {} column(s); at least 10 are required",
                kind.label(),
                tokens.len()
            ));
        }
        let local = split_hex_endpoint(tokens[1])
            .map_err(|err| format!("{} local address: {err}", kind.label()))?;
        let remote_raw = split_hex_endpoint(tokens[2])
            .map_err(|err| format!("{} remote address: {err}", kind.label()))?;
        let state_value = u32::from_str_radix(tokens[3], 16)
            .map_err(|_| format!("{} state column is not hex", kind.label()))?;
        let inode: u64 = tokens[9]
            .parse()
            .map_err(|_| format!("{} inode column is invalid", kind.label()))?;

        let state = if kind.is_udp() {
            SocketState::Listen
        } else {
            SocketState::from_linux(state_value)
        };
        let is_listening = kind.is_udp() || state == SocketState::Listen;
        let remote = if is_listening || is_zero_endpoint(&remote_raw.0, remote_raw.1) {
            None
        } else {
            Some((remote_raw.0, remote_raw.1))
        };

        rows.push(ParsedSocketRow {
            protocol: kind.protocol(),
            local_address: local.0,
            local_port: local.1,
            remote,
            state,
            is_listening,
            inode,
        });
    }
    if !saw_data {
        return Err(format!("{} table contained no rows", kind.label()));
    }
    Ok(rows)
}

fn split_hex_endpoint(field: &str) -> Result<(IpAddr, u16), String> {
    let Some((address, port)) = field.split_once(':') else {
        return Err("endpoint column lacks `address:port`".to_owned());
    };
    let port = u16::from_str_radix(port, 16).map_err(|_| "port is not hex".to_owned())?;
    Ok((parse_hex_address(address)?, port))
}

fn parse_hex_address(hex: &str) -> Result<IpAddr, String> {
    if hex.len() == 8 {
        let value =
            u32::from_str_radix(hex, 16).map_err(|_| "IPv4 address is not hex".to_owned())?;
        return Ok(IpAddr::V4(Ipv4Addr::new(
            (value & 0xff) as u8,
            ((value >> 8) & 0xff) as u8,
            ((value >> 16) & 0xff) as u8,
            ((value >> 24) & 0xff) as u8,
        )));
    }
    if hex.len() == 32 {
        let mut octets = Vec::with_capacity(16);
        for group_index in 0..4 {
            let group = &hex[group_index * 8..(group_index + 1) * 8];
            let value =
                u32::from_str_radix(group, 16).map_err(|_| "IPv6 address is not hex".to_owned())?;
            octets.extend_from_slice(&value.to_le_bytes());
        }
        let array: [u8; 16] = octets
            .as_slice()
            .try_into()
            .map_err(|_| "IPv6 address bytes are incomplete".to_owned())?;
        return Ok(IpAddr::V6(Ipv6Addr::from(array)));
    }
    Err(format!(
        "unexpected address width of {} hex digit(s)",
        hex.len()
    ))
}

fn is_zero_endpoint(address: &IpAddr, port: u16) -> bool {
    port == 0
        && match address {
            IpAddr::V4(v4) => v4.is_unspecified(),
            IpAddr::V6(v6) => v6.is_unspecified(),
        }
}

/// Extract the inode from a `/proc/<pid>/fd` symlink target `socket:[<inode>]`.
pub fn parse_socket_link(target: &str) -> Option<u64> {
    let rest = target.strip_prefix("socket:[")?;
    let inode = rest.strip_suffix(']')?;
    inode.parse().ok()
}

/// Compose socket entries with ownership attribution.
///
/// Ownership is enrichment: rows without a matching inode or process name keep
/// `pid`/`process_name` unset and coverage is unaffected.
pub fn build_socket_entries(
    rows: &[ParsedSocketRow],
    inode_map: &HashMap<u64, u32>,
    process_names: &HashMap<u32, String>,
) -> Vec<SocketEntry> {
    let mut sockets = Vec::with_capacity(rows.len());
    for row in rows {
        if sockets.len() >= MAX_SOCKET_ENTRIES {
            break;
        }
        let pid = inode_map.get(&row.inode).copied();
        sockets.push(SocketEntry {
            protocol: row.protocol,
            local_address: row.local_address,
            local_port: row.local_port,
            remote_address: row.remote.map(|(address, _)| address),
            remote_port: row.remote.map(|(_, port)| port),
            state: row.state,
            pid,
            process_name: pid.and_then(|pid| process_names.get(&pid).cloned()),
            is_listening: row.is_listening,
        });
    }
    sockets.sort_by(|a, b| {
        a.protocol
            .cmp(&b.protocol)
            .then_with(|| a.local_address.cmp(&b.local_address))
            .then_with(|| a.local_port.cmp(&b.local_port))
            .then_with(|| a.remote_address.cmp(&b.remote_address))
            .then_with(|| a.remote_port.cmp(&b.remote_port))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    sockets
}

/// Result of parsing ufw user rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedUfwRules {
    /// Parsed rule metadata.
    pub rules: Vec<FirewallRule>,
    /// Tuple lines whose fields could not be interpreted.
    pub malformed: usize,
}

/// Parse `ENABLE=yes|no` from a ufw configuration file.
pub fn parse_ufw_conf(input: &str) -> Option<bool> {
    for raw_line in input.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("ENABLE") {
            return match value.trim().to_ascii_lowercase().as_str() {
                "yes" | "true" | "1" => Some(true),
                "no" | "false" | "0" => Some(false),
                _ => None,
            };
        }
    }
    None
}

/// Parse ufw `### tuple ###` lines from `user.rules`.
pub fn parse_ufw_rules(input: &str) -> ParsedUfwRules {
    let mut parsed = ParsedUfwRules::default();
    let mut seen: Vec<String> = Vec::new();
    for raw_line in input.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        let Some(rest) = line.strip_prefix("### tuple ###") else {
            continue;
        };
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let Some(direction_token) = tokens.last().copied() else {
            parsed.malformed += 1;
            continue;
        };
        let direction = match direction_token {
            "in" => FirewallRuleDirection::Inbound,
            "out" => FirewallRuleDirection::Outbound,
            _ => {
                parsed.malformed += 1;
                continue;
            }
        };
        let Some(action_token) = tokens.first().copied() else {
            parsed.malformed += 1;
            continue;
        };
        let action = match action_token {
            "allow" => FirewallRuleAction::Allow,
            "deny" | "reject" | "limit" => FirewallRuleAction::Block,
            _ => {
                parsed.malformed += 1;
                continue;
            }
        };
        let (protocol, local_ports) = extract_protocol_and_port(&tokens);
        let port_label = local_ports.clone().unwrap_or_else(|| "any".to_owned());
        let proto_label = protocol.as_deref().unwrap_or("any").to_ascii_uppercase();
        let base = format!("ufw-{}-{}-{}", direction.as_str(), proto_label, port_label);
        let count = seen.iter().filter(|name| **name == base).count() + 1;
        seen.push(base.clone());
        let name = if count == 1 {
            base
        } else {
            format!("{base}#{count}")
        };
        parsed.rules.push(FirewallRule {
            name,
            display_name: Some("ufw user rule".to_owned()),
            direction,
            action,
            // Tuple lines describe rules ufw has materialized; they are active
            // configuration rather than pending changes.
            enabled: true,
            profiles: Vec::new(),
            local_ports,
            protocol,
            program: None,
        });
    }
    parsed
}

fn extract_protocol_and_port(tokens: &[&str]) -> (Option<String>, Option<String>) {
    // Interior tokens only; the first and last belong to action/direction.
    for index in 1..tokens.len().saturating_sub(1) {
        let token = tokens[index];
        if token == "tcp" || token == "udp" {
            let port = tokens
                .get(index + 1)
                .filter(|next| !next.is_empty() && next.chars().all(|ch| ch.is_ascii_digit()))
                .map(|next| clean_text(next, 16));
            return (Some(token.to_ascii_uppercase()), port);
        }
        if let Some((port, proto)) = token.split_once('/') {
            if (proto == "tcp" || proto == "udp")
                && !port.is_empty()
                && port.chars().all(|ch| ch.is_ascii_digit())
            {
                return (Some(proto.to_ascii_uppercase()), Some(clean_text(port, 16)));
            }
        }
    }
    // Tuples without a protocol/port filter (app-profile rules) stay valid
    // and simply carry no port metadata.
    (None, None)
}

/// Auth log parse outcome.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedAuthLog {
    /// Normalized SSH authentication events.
    pub events: Vec<AuthEvent>,
    /// sshd-looking lines whose payload could not be interpreted.
    pub malformed: usize,
}

/// Parse syslog-style sshd authentication lines.
///
/// `now` anchors year inference because syslog lines carry no year; timestamps
/// are UTC approximations of the syslog local clock.
pub fn parse_auth_log(input: &str, now: DateTime<Utc>) -> ParsedAuthLog {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mut parsed = ParsedAuthLog::default();
    for raw_line in input.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 6 {
            continue;
        }
        let month = tokens[0];
        if !MONTHS.contains(&month) {
            continue;
        }
        let Some(process) = tokens[4].strip_suffix(':') else {
            continue;
        };
        if !process.contains("sshd") {
            continue;
        }
        let month_index = MONTHS.iter().position(|candidate| candidate == &month);
        let Some(timestamp) = build_timestamp(
            month_index.map(|index| index + 1),
            tokens[1],
            tokens[2],
            now,
        ) else {
            parsed.malformed += 1;
            continue;
        };
        let payload = tokens[5..].join(" ");
        if let Some(event) = classify_sshd_payload(&payload, timestamp) {
            parsed.events.push(event);
        } else if payload.contains("Failed password")
            || payload.contains("Accepted password")
            || payload.contains("Accepted publickey")
        {
            parsed.malformed += 1;
        }
    }
    if parsed.events.len() > MAX_AUTH_EVENTS {
        let overflow = parsed.events.len() - MAX_AUTH_EVENTS;
        parsed.events.drain(..overflow);
    }
    parsed
}

fn build_timestamp(
    month: Option<usize>,
    day: &str,
    time: &str,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    let month = u32::try_from(month?).ok()?;
    let day: u32 = day.parse().ok()?;
    let parts: Vec<&str> = time.split(':').collect();
    if parts.len() != 3 {
        return None;
    }
    let hour: u32 = parts[0].parse().ok()?;
    let minute: u32 = parts[1].parse().ok()?;
    let second: u32 = parts[2].parse().ok()?;
    let time = NaiveTime::from_hms_opt(hour, minute, second)?;
    let mut year = now.year();
    let naive = NaiveDate::from_ymd_opt(year, month, day)?.and_time(time);
    let mut stamp = naive.and_utc();
    // A syslog month/day in the future relative to `now` belongs to the
    // previous year (log rotation across the new year).
    if stamp > now + chrono::Duration::days(1) {
        year -= 1;
        let naive = NaiveDate::from_ymd_opt(year, month, day)?.and_time(time);
        stamp = naive.and_utc();
    }
    DateTime::from_timestamp(stamp.timestamp(), 0)
}

fn classify_sshd_payload(payload: &str, timestamp: DateTime<Utc>) -> Option<AuthEvent> {
    let (kind, rest) = if let Some(rest) = payload.strip_prefix("Failed password for invalid user ")
    {
        (AuthEventKind::FailedLogin, rest)
    } else if let Some(rest) = payload.strip_prefix("Failed password for ") {
        (AuthEventKind::FailedLogin, rest)
    } else if let Some(rest) = payload.strip_prefix("Accepted password for ") {
        (AuthEventKind::SuccessfulLogin, rest)
    } else {
        let rest = payload.strip_prefix("Accepted publickey for ")?;
        (AuthEventKind::SuccessfulLogin, rest)
    };
    let account = rest
        .split_whitespace()
        .next()
        .map(|value| clean_text(value, 128))
        .filter(|value| !value.is_empty());
    let source_ip = payload
        .split(" from ")
        .nth(1)
        .and_then(|after| after.split_whitespace().next())
        .map(|value| clean_text(value, 64))
        .filter(|value| !value.is_empty());
    let summary = match kind {
        AuthEventKind::FailedLogin => "Failed SSH password logon (auth.log)".to_owned(),
        AuthEventKind::SuccessfulLogin => "Successful SSH logon (auth.log)".to_owned(),
        _ => "SSH security event (auth.log)".to_owned(),
    };
    Some(AuthEvent {
        timestamp,
        event_id: 0,
        kind,
        source: "auth.log".to_owned(),
        account,
        source_ip,
        logon_type: None,
        summary,
    })
}

/// Derive Ubuntu service states from observed process names.
///
/// Daemons present in the process inventory report `running`; anything else
/// reports `unknown` because systemd unit state is not queried by Sentinel.
pub fn service_states_from_names(names: &[String]) -> Vec<ServiceState> {
    let mut states = Vec::with_capacity(LINUX_CRITICAL_SERVICES.len());
    for (unit, comm_prefix) in LINUX_CRITICAL_SERVICES {
        let running = names
            .iter()
            .any(|name| name == comm_prefix || name.starts_with(comm_prefix));
        states.push(ServiceState {
            name: (*unit).to_owned(),
            display_name: None,
            state: if running {
                ServiceRunState::Running
            } else {
                ServiceRunState::Unknown
            },
            is_critical: true,
        });
    }
    states
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    const TCP: &str = include_str!("../../tests/fixtures/linux/proc/net/tcp");
    const TCP6: &str = include_str!("../../tests/fixtures/linux/proc/net/tcp6");
    const UDP: &str = include_str!("../../tests/fixtures/linux/proc/net/udp");
    const UDP6: &str = include_str!("../../tests/fixtures/linux/proc/net/udp6");
    const AUTH_LOG: &str = include_str!("../../tests/fixtures/linux/auth.log");
    const UFW_CONF: &str = include_str!("../../tests/fixtures/linux/ufw/ufw.conf");
    const UFW_RULES: &str = include_str!("../../tests/fixtures/linux/ufw/user.rules");

    fn anchor() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 7, 15, 10, 0, 0)
            .single()
            .expect("anchor time")
    }

    #[test]
    fn tcp_fixture_parses_listener_and_established_rows() {
        let rows = parse_proc_net_table(ProcNetTable::Tcp, TCP).expect("tcp rows");
        assert_eq!(rows.len(), 3);

        let loopback = &rows[0];
        assert_eq!(loopback.protocol, SocketProtocol::Tcp);
        assert_eq!(
            loopback.local_address,
            "127.0.0.1".parse::<IpAddr>().expect("addr")
        );
        assert_eq!(loopback.local_port, 8080);
        assert_eq!(loopback.state, SocketState::Listen);
        assert!(loopback.is_listening);
        assert_eq!(loopback.inode, 9001);
        assert_eq!(loopback.remote, None);

        let wildcard = &rows[1];
        assert_eq!(
            wildcard.local_address,
            "0.0.0.0".parse::<IpAddr>().expect("addr")
        );
        assert_eq!(wildcard.local_port, 445);
        assert!(wildcard.is_listening);

        let established = &rows[2];
        assert_eq!(
            established.local_address,
            "10.1.0.10".parse::<IpAddr>().expect("addr")
        );
        assert_eq!(established.local_port, 50000);
        assert_eq!(established.state, SocketState::Established);
        assert!(!established.is_listening);
        let (remote_address, remote_port) = established.remote.expect("remote endpoint");
        assert_eq!(
            remote_address,
            "203.0.113.107".parse::<IpAddr>().expect("addr")
        );
        assert_eq!(remote_port, 443);
    }

    #[test]
    fn ipv6_udp_and_tcp6_fixture_rows_parse() {
        let tcp6 = parse_proc_net_table(ProcNetTable::Tcp6, TCP6).expect("tcp6 rows");
        assert_eq!(tcp6.len(), 1);
        assert_eq!(
            tcp6[0].local_address,
            "::1".parse::<IpAddr>().expect("addr")
        );
        assert_eq!(tcp6[0].local_port, 8080);
        assert_eq!(tcp6[0].state, SocketState::Listen);
        assert_eq!(tcp6[0].inode, 9100);

        let udp = parse_proc_net_table(ProcNetTable::Udp, UDP).expect("udp rows");
        assert_eq!(udp.len(), 1);
        assert_eq!(
            udp[0].local_address,
            "127.0.0.1".parse::<IpAddr>().expect("addr")
        );
        assert_eq!(udp[0].local_port, 5353);
        assert_eq!(udp[0].state, SocketState::Listen);
        assert!(udp[0].is_listening);
        assert_eq!(udp[0].inode, 9200);

        let udp6 = parse_proc_net_table(ProcNetTable::Udp6, UDP6).expect("udp6 rows");
        assert_eq!(udp6.len(), 1);
        assert_eq!(
            udp6[0].local_address,
            "fe80::1".parse::<IpAddr>().expect("addr")
        );
        assert_eq!(udp6[0].local_port, 1900);
        assert_eq!(udp6[0].inode, 9300);
    }

    #[test]
    fn malformed_rows_and_empty_tables_fail_explicitly() {
        assert!(parse_proc_net_table(ProcNetTable::Tcp, "").is_err());
        assert!(parse_proc_net_table(ProcNetTable::Tcp, "header only\n").is_err());
        let short_row = "  0: 0100007F:1F90 00000000:0000 0A 0 0 0 0\n";
        assert!(parse_proc_net_table(ProcNetTable::Tcp, short_row).is_err());
        let bad_address = "  0: NOTHEX:1F90 00000000:0000 0A 0 0 0 0 0 9001\n";
        assert!(parse_proc_net_table(ProcNetTable::Tcp, bad_address).is_err());
    }

    #[test]
    fn socket_links_parse_and_bad_links_are_ignored() {
        assert_eq!(parse_socket_link("socket:[4813]"), Some(4813));
        assert_eq!(parse_socket_link("socket:4813"), None);
        assert_eq!(parse_socket_link("/proc/1/fd/3"), None);
        assert_eq!(parse_socket_link("socket:[abc]"), None);
    }

    #[test]
    fn attribution_maps_inodes_to_pid_and_process_name() {
        let tcp_rows = parse_proc_net_table(ProcNetTable::Tcp, TCP).expect("tcp rows");
        let inode_map = HashMap::from([(9001u64, 410u32)]);
        let names = HashMap::from([(410u32, "sshd".to_owned())]);
        let sockets = build_socket_entries(&tcp_rows, &inode_map, &names);
        let attributed = sockets
            .iter()
            .find(|socket| socket.local_port == 8080)
            .expect("loopback listener");
        assert_eq!(attributed.pid, Some(410));
        assert_eq!(attributed.process_name.as_deref(), Some("sshd"));
        let unattributed = sockets
            .iter()
            .find(|socket| socket.local_port == 445)
            .expect("wildcard listener");
        assert_eq!(unattributed.pid, None);
        assert_eq!(unattributed.process_name, None);
        assert!(sockets.len() <= tcp_rows.len());
    }

    #[test]
    fn ufw_conf_parses_enable_states_and_ignores_noise() {
        assert_eq!(parse_ufw_conf(UFW_CONF), Some(true));
        assert_eq!(
            parse_ufw_conf("# comment\nENABLE=no\nLOGLEVEL=low\n"),
            Some(false)
        );
        assert_eq!(parse_ufw_conf("LOGLEVEL=low\n"), None);
        assert_eq!(parse_ufw_conf(""), None);
        assert_eq!(parse_ufw_conf("ENABLE=maybe\n"), None);
    }

    #[test]
    fn ufw_rules_fixture_parses_allow_deny_and_slash_port_forms() {
        let parsed = parse_ufw_rules(UFW_RULES);
        assert_eq!(parsed.malformed, 0);
        assert_eq!(parsed.rules.len(), 4);

        let git = &parsed.rules[0];
        assert_eq!(git.name, "ufw-inbound-TCP-9418");
        assert_eq!(git.direction, FirewallRuleDirection::Inbound);
        assert_eq!(git.action, FirewallRuleAction::Allow);
        assert!(git.enabled);
        assert_eq!(git.protocol.as_deref(), Some("TCP"));
        assert_eq!(git.local_ports.as_deref(), Some("9418"));

        let mdns = &parsed.rules[1];
        assert_eq!(mdns.protocol.as_deref(), Some("UDP"));
        assert_eq!(mdns.local_ports.as_deref(), Some("5353"));

        let denied = &parsed.rules[2];
        assert_eq!(denied.action, FirewallRuleAction::Block);
        assert_eq!(denied.local_ports.as_deref(), Some("4444"));

        let http = &parsed.rules[3];
        assert_eq!(http.name, "ufw-inbound-TCP-80");
        assert_eq!(http.protocol.as_deref(), Some("TCP"));
        assert_eq!(http.local_ports.as_deref(), Some("80"));

        assert!(
            parsed
                .rules
                .iter()
                .all(|rule| rule.display_name.is_some() && rule.program.is_none())
        );
    }

    #[test]
    fn duplicate_ufw_rules_get_stable_distinct_names() {
        let input = "### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n";
        let parsed = parse_ufw_rules(input);
        assert_eq!(parsed.rules.len(), 2);
        assert_eq!(parsed.rules[0].name, "ufw-inbound-TCP-22");
        assert_eq!(parsed.rules[1].name, "ufw-inbound-TCP-22#2");
    }

    #[test]
    fn malformed_tuples_are_counted_and_skipped() {
        let input = "### tuple ###\n### tuple ### allow tcp 9418 0.0.0.0/0 any 0.0.0.0/0 sideways\n### tuple ### permit tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n";
        let parsed = parse_ufw_rules(input);
        assert_eq!(parsed.malformed, 3);
        assert!(parsed.rules.is_empty());
    }

    #[test]
    fn auth_fixture_parses_failures_success_and_ignores_noise() {
        let parsed = parse_auth_log(AUTH_LOG, anchor());
        assert_eq!(parsed.malformed, 0);
        assert_eq!(parsed.events.len(), 3);

        let invalid = &parsed.events[0];
        assert_eq!(invalid.kind, AuthEventKind::FailedLogin);
        assert_eq!(invalid.account.as_deref(), Some("admin"));
        assert_eq!(invalid.source_ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(invalid.source, "auth.log");

        let named = &parsed.events[1];
        assert_eq!(named.kind, AuthEventKind::FailedLogin);
        assert_eq!(named.account.as_deref(), Some("alice"));

        let accepted = &parsed.events[2];
        assert_eq!(accepted.kind, AuthEventKind::SuccessfulLogin);
        assert_eq!(accepted.account.as_deref(), Some("alice"));
        assert_eq!(accepted.source_ip.as_deref(), Some("192.0.2.7"));
    }

    #[test]
    fn auth_timestamps_infer_year_and_rolls_back_future_dates() {
        let parsed = parse_auth_log(AUTH_LOG, anchor());
        let first = parsed.events[0].timestamp;
        assert!(first.to_rfc3339().starts_with("2026-07-15T09:14:22"));

        let next_year_log =
            "Jan 02 03:04:05 host sshd[9]: Failed password for bob from 192.0.2.1 port 1 ssh2\n";
        let rolled = parse_auth_log(next_year_log, anchor());
        assert!(
            rolled.events[0]
                .timestamp
                .to_rfc3339()
                .starts_with("2026-01-02")
        );
    }

    #[test]
    fn hostile_auth_fields_are_bounded_and_blank_payloads_are_malformed() {
        let long_user = "x".repeat(400);
        let log = format!(
            "Jul 15 09:14:22 host sshd[1]: Failed password for {long_user} from 203.0.113.9 port 5 ssh2\n"
        );
        let parsed = parse_auth_log(&log, anchor());
        let account = parsed.events[0].account.clone().unwrap_or_default();
        assert!(account.chars().count() <= 128);

        let broken = "Jul 15 09:14:22 host sshd[1]: Failed password\n";
        let parsed = parse_auth_log(broken, anchor());
        assert_eq!(parsed.malformed, 1);
        assert!(parsed.events.is_empty());
    }

    #[test]
    fn service_states_mark_running_and_unknown_without_false_stopped() {
        let names = vec![
            "systemd".to_owned(),
            "systemd-journal".to_owned(),
            "sshd".to_owned(),
            "Web Content (tab)".to_owned(),
        ];
        let states = service_states_from_names(&names);
        let sshd = states
            .iter()
            .find(|state| state.name == "sshd")
            .expect("sshd entry");
        assert_eq!(sshd.state, ServiceRunState::Running);
        let journald = states
            .iter()
            .find(|state| state.name == "systemd-journald")
            .expect("journald entry");
        assert_eq!(journald.state, ServiceRunState::Running);
        let cron = states
            .iter()
            .find(|state| state.name == "cron")
            .expect("cron entry");
        assert_eq!(cron.state, ServiceRunState::Unknown);
        assert!(states.iter().all(|state| state.is_critical));
    }
}
