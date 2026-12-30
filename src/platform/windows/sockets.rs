//! Windows socket inventory using IP Helper extended tables.
//!
//! Read-only collection of IPv4 and IPv6 TCP endpoints
//! (`GetExtendedTcpTable`, `TCP_TABLE_OWNER_PID_ALL`) and UDP endpoints
//! (`GetExtendedUdpTable`, `UDP_TABLE_OWNER_PID`). TCP listeners and UDP bound
//! endpoints are marked as listening. Process names are resolved from the
//! existing Toolhelp32 process snapshot; command lines are never collected.
//!
//! The tables are available to normal users. Individual table failures are
//! reported as partial coverage rather than an empty successful result.

use std::collections::HashMap;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    MIB_TCP6TABLE_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use crate::model::{
    CollectorError, CollectorOutput, CollectorStatus, SocketEntry, SocketProtocol, SocketState,
};

const MAX_SOCKET_ENTRIES: usize = 8192;
const MAX_TABLE_BUFFER_BYTES: usize = 8 * 1024 * 1024;
const TABLE_ATTEMPTS: usize = 4;
const TCP_ROW_V4_LEN: usize = size_of::<MIB_TCPROW_OWNER_PID>();
const TCP_ROW_V6_LEN: usize = size_of::<MIB_TCP6ROW_OWNER_PID>();
const UDP_ROW_V4_LEN: usize = size_of::<MIB_UDPROW_OWNER_PID>();
const UDP_ROW_V6_LEN: usize = size_of::<MIB_UDP6ROW_OWNER_PID>();
const TABLE_HEADER_LEN: usize = size_of::<u32>();

// Compile-time sanity checks for table headers used to size query buffers.
const _: () = {
    assert!(size_of::<MIB_TCPTABLE_OWNER_PID>() >= TABLE_HEADER_LEN + TCP_ROW_V4_LEN);
    assert!(size_of::<MIB_TCP6TABLE_OWNER_PID>() >= TABLE_HEADER_LEN + TCP_ROW_V6_LEN);
    assert!(size_of::<MIB_UDPTABLE_OWNER_PID>() >= TABLE_HEADER_LEN + UDP_ROW_V4_LEN);
    assert!(size_of::<MIB_UDP6TABLE_OWNER_PID>() >= TABLE_HEADER_LEN + UDP_ROW_V6_LEN);
};

#[derive(Debug, Clone, Copy)]
enum TableKind {
    TcpV4,
    TcpV6,
    UdpV4,
    UdpV6,
}

impl TableKind {
    fn label(self) -> &'static str {
        match self {
            Self::TcpV4 => "IPv4 TCP",
            Self::TcpV6 => "IPv6 TCP",
            Self::UdpV4 => "IPv4 UDP",
            Self::UdpV6 => "IPv6 UDP",
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::TcpV4 => "tcp_ipv4_table_failed",
            Self::TcpV6 => "tcp_ipv6_table_failed",
            Self::UdpV4 => "udp_ipv4_table_failed",
            Self::UdpV6 => "udp_ipv6_table_failed",
        }
    }
}

pub(super) fn collect_sockets() -> CollectorOutput<Vec<SocketEntry>> {
    let process_map = super::processes::collect_processes();
    let names: HashMap<u32, String> = process_map
        .data
        .iter()
        .map(|process| (process.pid, process.name.clone()))
        .collect();

    let mut errors = Vec::new();
    let mut all_errors_are_permission = true;
    let mut successful_tables = 0usize;
    let mut sockets = Vec::new();
    let mut truncated = false;

    for kind in [
        TableKind::TcpV4,
        TableKind::TcpV6,
        TableKind::UdpV4,
        TableKind::UdpV6,
    ] {
        match query_table(kind) {
            Ok(buffer) => match parse_table(kind, &buffer) {
                Ok(rows) => {
                    successful_tables += 1;
                    for (
                        protocol,
                        local_address,
                        local_port,
                        remote_address,
                        remote_port,
                        state,
                        pid,
                        is_listening,
                    ) in rows
                    {
                        if sockets.len() >= MAX_SOCKET_ENTRIES {
                            truncated = true;
                            break;
                        }
                        let process_name = names.get(&pid).cloned();
                        sockets.push(SocketEntry {
                            protocol,
                            local_address,
                            local_port,
                            remote_address,
                            remote_port,
                            state,
                            pid: Some(pid),
                            process_name,
                            is_listening,
                        });
                    }
                }
                Err(reason) => {
                    all_errors_are_permission = false;
                    errors.push(CollectorError::new(
                        "socket_table_parse_failed",
                        format!(
                            "{} socket table could not be parsed: {reason}",
                            kind.label()
                        ),
                    ));
                }
            },
            Err(code) => {
                if code != ERROR_ACCESS_DENIED {
                    all_errors_are_permission = false;
                }
                let error_code = if code == ERROR_ACCESS_DENIED {
                    "permission_required"
                } else {
                    kind.code()
                };
                errors.push(CollectorError::new(
                    error_code,
                    format!(
                        "{} socket table query failed with Windows error {code}",
                        kind.label()
                    ),
                ));
            }
        }
        if truncated {
            break;
        }
    }

    if truncated {
        errors.push(CollectorError::new(
            "socket_list_truncated",
            format!("socket inventory exceeded {MAX_SOCKET_ENTRIES} entries and was truncated"),
        ));
    }

    // Process names enrich socket rows but are not required for socket coverage.
    if process_map.status != CollectorStatus::Success {
        let code = process_map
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

    let status = if successful_tables == 0 {
        if all_errors_are_permission {
            CollectorStatus::PermissionRequired
        } else {
            CollectorStatus::Failed
        }
    } else if errors.is_empty() {
        CollectorStatus::Success
    } else {
        CollectorStatus::Partial
    };

    sockets.sort_by(|a, b| {
        a.protocol
            .cmp(&b.protocol)
            .then_with(|| a.local_address.cmp(&b.local_address))
            .then_with(|| a.local_port.cmp(&b.local_port))
            .then_with(|| a.remote_address.cmp(&b.remote_address))
            .then_with(|| a.remote_port.cmp(&b.remote_port))
            .then_with(|| a.pid.cmp(&b.pid))
    });

    CollectorOutput {
        status,
        data: sockets,
        errors,
    }
}

fn query_table(kind: TableKind) -> Result<Vec<u8>, u32> {
    let mut size: u32 = 0;
    let mut buffer: Vec<u8> = Vec::new();

    for attempt in 0..TABLE_ATTEMPTS {
        if attempt > 0 {
            let requested = usize::try_from(size).unwrap_or(MAX_TABLE_BUFFER_BYTES);
            if requested > MAX_TABLE_BUFFER_BYTES {
                return Err(ERROR_INSUFFICIENT_BUFFER);
            }
            let capacity = requested.max(16 * 1024);
            buffer = vec![0u8; capacity];
            size = u32::try_from(buffer.len()).map_err(|_| ERROR_INSUFFICIENT_BUFFER)?;
        }

        // SAFETY: when `buffer` is empty the API is called with a null pointer
        // and zero size solely to discover the required buffer size. Otherwise
        // `buffer` is writable for exactly `size` bytes and `size` is a valid
        // in/out pointer.
        let result = unsafe {
            let ptr = if buffer.is_empty() {
                std::ptr::null_mut()
            } else {
                buffer.as_mut_ptr().cast()
            };
            match kind {
                TableKind::TcpV4 => GetExtendedTcpTable(
                    ptr,
                    &mut size,
                    0,
                    AF_INET as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                ),
                TableKind::TcpV6 => GetExtendedTcpTable(
                    ptr,
                    &mut size,
                    0,
                    AF_INET6 as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                ),
                TableKind::UdpV4 => {
                    GetExtendedUdpTable(ptr, &mut size, 0, AF_INET as u32, UDP_TABLE_OWNER_PID, 0)
                }
                TableKind::UdpV6 => {
                    GetExtendedUdpTable(ptr, &mut size, 0, AF_INET6 as u32, UDP_TABLE_OWNER_PID, 0)
                }
            }
        };

        if result == NO_ERROR {
            let used = usize::try_from(size).unwrap_or(0).min(buffer.len());
            buffer.truncate(used);
            return Ok(buffer);
        }
        if result != ERROR_INSUFFICIENT_BUFFER {
            return Err(result);
        }
        // ERROR_INSUFFICIENT_BUFFER with a non-empty buffer means the table grew
        // between calls; loop and retry with the newly reported size.
        if attempt + 1 == TABLE_ATTEMPTS {
            return Err(result);
        }
    }
    Err(ERROR_INSUFFICIENT_BUFFER)
}

type ParsedRow = (
    SocketProtocol,
    IpAddr,
    u16,
    Option<IpAddr>,
    Option<u16>,
    SocketState,
    u32,
    bool,
);

fn parse_table(kind: TableKind, buffer: &[u8]) -> Result<Vec<ParsedRow>, String> {
    let (row_len, label) = match kind {
        TableKind::TcpV4 => (TCP_ROW_V4_LEN, "IPv4 TCP"),
        TableKind::TcpV6 => (TCP_ROW_V6_LEN, "IPv6 TCP"),
        TableKind::UdpV4 => (UDP_ROW_V4_LEN, "IPv4 UDP"),
        TableKind::UdpV6 => (UDP_ROW_V6_LEN, "IPv6 UDP"),
    };
    if buffer.len() < TABLE_HEADER_LEN {
        return Err(format!("{label} buffer shorter than table header"));
    }
    let count = read_u32(buffer, 0)? as usize;
    let needed = TABLE_HEADER_LEN
        .checked_add(count.checked_mul(row_len).ok_or("entry count overflow")?)
        .ok_or("entry count overflow")?;
    if buffer.len() < needed {
        return Err(format!(
            "{label} buffer holds {} bytes but {needed} bytes are required for {count} rows",
            buffer.len()
        ));
    }

    let mut rows = Vec::with_capacity(count.min(MAX_SOCKET_ENTRIES));
    for index in 0..count {
        let start = TABLE_HEADER_LEN + index * row_len;
        let row = &buffer[start..start + row_len];
        rows.push(match kind {
            TableKind::TcpV4 => parse_tcp_v4_row(row)?,
            TableKind::TcpV6 => parse_tcp_v6_row(row)?,
            TableKind::UdpV4 => parse_udp_v4_row(row)?,
            TableKind::UdpV6 => parse_udp_v6_row(row)?,
        });
    }
    Ok(rows)
}

fn parse_tcp_v4_row(row: &[u8]) -> Result<ParsedRow, String> {
    if row.len() < TCP_ROW_V4_LEN {
        return Err("short IPv4 TCP row".to_owned());
    }
    let state = SocketState::from_windows(read_u32(row, 0)?);
    let local_address = ipv4_from_dword(read_u32(row, 4)?);
    let local_port = port_from_dword(read_u32(row, 8)?);
    let remote_address_raw = read_u32(row, 12)?;
    let remote_port = port_from_dword(read_u32(row, 16)?);
    let pid = read_u32(row, 20)?;
    let remote_address = (remote_address_raw != 0).then(|| ipv4_from_dword(remote_address_raw));
    Ok((
        SocketProtocol::Tcp,
        IpAddr::V4(local_address),
        local_port,
        remote_address.map(IpAddr::V4),
        (remote_port != 0).then_some(remote_port),
        state,
        pid,
        state == SocketState::Listen,
    ))
}

fn parse_tcp_v6_row(row: &[u8]) -> Result<ParsedRow, String> {
    if row.len() < TCP_ROW_V6_LEN {
        return Err("short IPv6 TCP row".to_owned());
    }
    let local_address = ipv6_from_slice(&row[0..16])?;
    let local_port = port_from_dword(read_u32(row, 20)?);
    let remote_address = ipv6_from_slice(&row[24..40])?;
    let remote_port = port_from_dword(read_u32(row, 44)?);
    let state = SocketState::from_windows(read_u32(row, 48)?);
    let pid = read_u32(row, 52)?;
    let remote = (!remote_address.is_unspecified()).then_some(remote_address);
    Ok((
        SocketProtocol::Tcp,
        IpAddr::V6(local_address),
        local_port,
        remote.map(IpAddr::V6),
        (remote_port != 0).then_some(remote_port),
        state,
        pid,
        state == SocketState::Listen,
    ))
}

fn parse_udp_v4_row(row: &[u8]) -> Result<ParsedRow, String> {
    if row.len() < UDP_ROW_V4_LEN {
        return Err("short IPv4 UDP row".to_owned());
    }
    let local_address = ipv4_from_dword(read_u32(row, 0)?);
    let local_port = port_from_dword(read_u32(row, 4)?);
    let pid = read_u32(row, 8)?;
    Ok((
        SocketProtocol::Udp,
        IpAddr::V4(local_address),
        local_port,
        None,
        None,
        SocketState::Listen,
        pid,
        true,
    ))
}

fn parse_udp_v6_row(row: &[u8]) -> Result<ParsedRow, String> {
    if row.len() < UDP_ROW_V6_LEN {
        return Err("short IPv6 UDP row".to_owned());
    }
    let local_address = ipv6_from_slice(&row[0..16])?;
    let local_port = port_from_dword(read_u32(row, 20)?);
    let pid = read_u32(row, 24)?;
    Ok((
        SocketProtocol::Udp,
        IpAddr::V6(local_address),
        local_port,
        None,
        None,
        SocketState::Listen,
        pid,
        true,
    ))
}

fn read_u32(row: &[u8], offset: usize) -> Result<u32, String> {
    let bytes: [u8; 4] = row
        .get(offset..offset + 4)
        .ok_or_else(|| "row buffer too short".to_owned())?
        .try_into()
        .map_err(|_| "row buffer too short".to_owned())?;
    Ok(u32::from_ne_bytes(bytes))
}

fn ipv4_from_dword(value: u32) -> Ipv4Addr {
    // IPv4 addresses in IP Helper tables are in network byte order.
    Ipv4Addr::from(u32::from_be(value))
}

fn ipv6_from_slice(bytes: &[u8]) -> Result<Ipv6Addr, String> {
    let array: [u8; 16] = bytes
        .get(0..16)
        .ok_or_else(|| "short IPv6 address".to_owned())?
        .try_into()
        .map_err(|_| "short IPv6 address".to_owned())?;
    Ok(Ipv6Addr::from(array))
}

/// Convert the network-byte-order port stored in a DWORD.
fn port_from_dword(value: u32) -> u16 {
    u16::from_be((value & 0xffff) as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_u32(buffer: &mut Vec<u8>, value: u32) {
        buffer.extend_from_slice(&value.to_ne_bytes());
    }

    fn dword_from_ipv4(ip: Ipv4Addr) -> u32 {
        // Windows stores IPv4 addresses in network byte order in memory.
        u32::from_ne_bytes(ip.octets())
    }

    fn dword_from_port(port: u16) -> u32 {
        // Network byte order in the low 16 bits as seen by Windows.
        u32::from(u16::from_be(port))
    }

    #[test]
    fn port_conversion_uses_network_byte_order() {
        assert_eq!(port_from_dword(dword_from_port(80)), 80);
        assert_eq!(port_from_dword(dword_from_port(445)), 445);
        assert_eq!(port_from_dword(0x5000), 80);
    }

    #[test]
    fn parses_ipv4_tcp_listener_and_established_rows() {
        let mut buffer = Vec::new();
        push_u32(&mut buffer, 2);
        // Listener on 0.0.0.0:445 pid 4.
        push_u32(&mut buffer, 2); // LISTEN
        push_u32(&mut buffer, dword_from_ipv4(Ipv4Addr::UNSPECIFIED));
        push_u32(&mut buffer, dword_from_port(445));
        push_u32(&mut buffer, 0);
        push_u32(&mut buffer, 0);
        push_u32(&mut buffer, 4);
        // Established 192.168.1.10:51000 -> 203.0.113.5:443 pid 1234.
        push_u32(&mut buffer, 5);
        push_u32(&mut buffer, dword_from_ipv4(Ipv4Addr::new(192, 168, 1, 10)));
        push_u32(&mut buffer, dword_from_port(51000));
        push_u32(&mut buffer, dword_from_ipv4(Ipv4Addr::new(203, 0, 113, 5)));
        push_u32(&mut buffer, dword_from_port(443));
        push_u32(&mut buffer, 1234);
        assert_eq!(buffer.len(), TABLE_HEADER_LEN + 2 * TCP_ROW_V4_LEN);

        let rows = parse_table(TableKind::TcpV4, &buffer).expect("valid table");
        assert_eq!(rows.len(), 2);
        let (protocol, local, port, remote, remote_port, state, pid, listening) = rows[0];
        assert_eq!(protocol, SocketProtocol::Tcp);
        assert_eq!(local, "0.0.0.0".parse::<IpAddr>().expect("addr"));
        assert_eq!(port, 445);
        assert_eq!(remote, None);
        assert_eq!(remote_port, None);
        assert_eq!(state, SocketState::Listen);
        assert_eq!(pid, 4);
        assert!(listening);

        let (_, local, port, remote, remote_port, state, pid, listening) = rows[1];
        assert_eq!(local, "192.168.1.10".parse::<IpAddr>().expect("addr"));
        assert_eq!(port, 51000);
        assert_eq!(remote, Some("203.0.113.5".parse::<IpAddr>().expect("addr")));
        assert_eq!(remote_port, Some(443));
        assert_eq!(state, SocketState::Established);
        assert_eq!(pid, 1234);
        assert!(!listening);
    }

    #[test]
    fn parses_ipv6_tcp_listener() {
        let mut buffer = Vec::new();
        push_u32(&mut buffer, 1);
        buffer.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        push_u32(&mut buffer, 0); // scope
        push_u32(&mut buffer, dword_from_port(8080));
        buffer.extend_from_slice(&Ipv6Addr::UNSPECIFIED.octets());
        push_u32(&mut buffer, 0);
        push_u32(&mut buffer, 0);
        push_u32(&mut buffer, 2); // LISTEN
        push_u32(&mut buffer, 777);
        assert_eq!(buffer.len(), TABLE_HEADER_LEN + TCP_ROW_V6_LEN);

        let rows = parse_table(TableKind::TcpV6, &buffer).expect("valid table");
        assert_eq!(rows.len(), 1);
        let (protocol, local, port, remote, _, state, pid, listening) = rows[0];
        assert_eq!(protocol, SocketProtocol::Tcp);
        assert_eq!(local, "::1".parse::<IpAddr>().expect("addr"));
        assert_eq!(port, 8080);
        assert_eq!(remote, None);
        assert_eq!(state, SocketState::Listen);
        assert_eq!(pid, 777);
        assert!(listening);
    }

    #[test]
    fn parses_udp_ipv4_and_ipv6_bound_rows() {
        let mut v4 = Vec::new();
        push_u32(&mut v4, 1);
        push_u32(&mut v4, dword_from_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        push_u32(&mut v4, dword_from_port(5353));
        push_u32(&mut v4, 999);
        assert_eq!(v4.len(), TABLE_HEADER_LEN + UDP_ROW_V4_LEN);
        let rows = parse_table(TableKind::UdpV4, &v4).expect("valid udp4");
        assert_eq!(rows[0].0, SocketProtocol::Udp);
        assert_eq!(rows[0].2, 5353);
        assert_eq!(rows[0].6, 999);
        assert!(rows[0].7);
        assert_eq!(rows[0].5, SocketState::Listen);

        let mut v6 = Vec::new();
        push_u32(&mut v6, 1);
        v6.extend_from_slice(&"fe80::1".parse::<Ipv6Addr>().expect("addr").octets());
        push_u32(&mut v6, 0);
        push_u32(&mut v6, dword_from_port(1900));
        push_u32(&mut v6, 1001);
        assert_eq!(v6.len(), TABLE_HEADER_LEN + UDP_ROW_V6_LEN);
        let rows = parse_table(TableKind::UdpV6, &v6).expect("valid udp6");
        assert_eq!(rows[0].1, "fe80::1".parse::<IpAddr>().expect("addr"));
        assert_eq!(rows[0].2, 1900);
        assert_eq!(rows[0].6, 1001);
        assert!(rows[0].7);
    }

    #[test]
    fn rejects_truncated_or_inconsistent_tables() {
        assert!(parse_table(TableKind::TcpV4, &[0, 0]).is_err());
        let mut bad = Vec::new();
        push_u32(&mut bad, 2);
        push_u32(&mut bad, 0);
        let err = parse_table(TableKind::TcpV4, &bad).expect_err("short rows must fail");
        assert!(err.contains("required"));
    }

    #[test]
    fn empty_table_parses_as_zero_rows() {
        let mut buffer = Vec::new();
        push_u32(&mut buffer, 0);
        let rows = parse_table(TableKind::TcpV4, &buffer).expect("empty table");
        assert!(rows.is_empty());
    }
}
