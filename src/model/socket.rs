//! Normalized socket and listening-port models.

use std::fmt;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::model::Platform;
use crate::model::inventory::CollectorOutput;

/// Transport protocol of a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SocketProtocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

impl SocketProtocol {
    /// Lowercase wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

impl fmt::Display for SocketProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Normalized TCP state. UDP endpoints are represented as `listen` because the
/// Windows UDP table does not expose connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SocketState {
    /// Listening for inbound connections.
    Listen,
    /// Established connection.
    Established,
    /// SYN sent.
    SynSent,
    /// SYN received.
    SynReceived,
    /// FIN wait 1.
    FinWait1,
    /// FIN wait 2.
    FinWait2,
    /// Close wait.
    CloseWait,
    /// Closing.
    Closing,
    /// Last ACK.
    LastAck,
    /// Time wait.
    TimeWait,
    /// Delete TCB.
    DeleteTcb,
    /// Closed or otherwise not mapped.
    Closed,
    /// State not reported or not recognized.
    Unknown,
}

impl SocketState {
    /// Lowercase wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Listen => "listen",
            Self::Established => "established",
            Self::SynSent => "syn_sent",
            Self::SynReceived => "syn_received",
            Self::FinWait1 => "fin_wait_1",
            Self::FinWait2 => "fin_wait_2",
            Self::CloseWait => "close_wait",
            Self::Closing => "closing",
            Self::LastAck => "last_ack",
            Self::TimeWait => "time_wait",
            Self::DeleteTcb => "delete_tcb",
            Self::Closed => "closed",
            Self::Unknown => "unknown",
        }
    }

    /// Map a Linux `/proc/net/tcp*` hex state column to a normalized state.
    pub const fn from_linux(value: u32) -> Self {
        match value {
            0x01 => Self::Established,
            0x02 => Self::SynSent,
            0x03 => Self::SynReceived,
            0x04 => Self::FinWait1,
            0x05 => Self::FinWait2,
            0x06 => Self::TimeWait,
            0x07 => Self::Closed,
            0x08 => Self::CloseWait,
            0x09 => Self::LastAck,
            0x0A => Self::Listen,
            0x0B => Self::Closing,
            _ => Self::Unknown,
        }
    }

    /// Map a Windows `MIB_TCP_STATE` numeric value.
    pub const fn from_windows(value: u32) -> Self {
        match value {
            2 => Self::Listen,
            3 => Self::SynSent,
            4 => Self::SynReceived,
            5 => Self::Established,
            6 => Self::FinWait1,
            7 => Self::FinWait2,
            8 => Self::CloseWait,
            9 => Self::Closing,
            10 => Self::LastAck,
            11 => Self::TimeWait,
            12 => Self::DeleteTcb,
            1 => Self::Closed,
            _ => Self::Unknown,
        }
    }
}

impl fmt::Display for SocketState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Exposure classification of a local bind address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindScope {
    /// Loopback only (`127.0.0.0/8`, `::1`).
    Loopback,
    /// Private / RFC1918 or IPv6 unique-local address.
    Private,
    /// Link-local address (`169.254.0.0/16`, `fe80::/10`).
    LinkLocal,
    /// Publicly routable address.
    Public,
    /// Unspecified address (`0.0.0.0` or `::`) bound on all interfaces.
    Unspecified,
}

impl BindScope {
    /// Lowercase wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Loopback => "loopback",
            Self::Private => "private",
            Self::LinkLocal => "link_local",
            Self::Public => "public",
            Self::Unspecified => "unspecified",
        }
    }

    /// Whether the bind address is reachable beyond loopback.
    ///
    /// This is an exposure classification only; it does not mean the port is
    /// reachable through a firewall or that the service is malicious.
    pub const fn is_non_loopback(self) -> bool {
        !matches!(self, Self::Loopback)
    }
}

impl fmt::Display for BindScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classify a local bind address by scope.
pub fn classify_bind_scope(address: IpAddr) -> BindScope {
    match address {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                BindScope::Loopback
            } else if v4.is_unspecified() {
                BindScope::Unspecified
            } else if v4.is_link_local() {
                BindScope::LinkLocal
            } else if v4.is_private() {
                BindScope::Private
            } else {
                BindScope::Public
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                BindScope::Loopback
            } else if v6.is_unspecified() {
                BindScope::Unspecified
            } else {
                let first = v6.segments()[0];
                if (first & 0xffc0) == 0xfe80 {
                    BindScope::LinkLocal
                } else if (first & 0xfe00) == 0xfc00 {
                    BindScope::Private
                } else if let Some(v4) = v6.to_ipv4_mapped() {
                    classify_bind_scope(IpAddr::V4(v4))
                } else {
                    BindScope::Public
                }
            }
        }
    }
}

/// One normalized TCP or UDP endpoint observed on the local host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketEntry {
    /// Transport protocol.
    pub protocol: SocketProtocol,
    /// Local bind address.
    pub local_address: IpAddr,
    /// Local port.
    pub local_port: u16,
    /// Remote address for connected sockets when available.
    pub remote_address: Option<IpAddr>,
    /// Remote port for connected sockets when available.
    pub remote_port: Option<u16>,
    /// Connection state.
    pub state: SocketState,
    /// Owning process ID when reported by the OS.
    pub pid: Option<u32>,
    /// Owning process name when available from the process inventory.
    pub process_name: Option<String>,
    /// Whether this endpoint is listening/bound for inbound traffic.
    pub is_listening: bool,
}

impl SocketEntry {
    /// Exposure scope of the local bind address.
    pub fn bind_scope(&self) -> BindScope {
        classify_bind_scope(self.local_address)
    }

    /// Stable baseline identity for a listening endpoint: protocol and bind endpoint.
    pub fn entity_key(&self) -> String {
        format!(
            "{}|{}:{}",
            self.protocol.as_str(),
            self.local_address,
            self.local_port
        )
    }

    /// Human-readable bind endpoint.
    pub fn endpoint(&self) -> String {
        if self.local_address.is_ipv6() {
            format!("[{}]:{}", self.local_address, self.local_port)
        } else {
            format!("{}:{}", self.local_address, self.local_port)
        }
    }

    /// Keep only listening/bound endpoints, sorted deterministically.
    pub fn listening_only(mut sockets: Vec<Self>) -> Vec<Self> {
        sockets.retain(|socket| socket.is_listening);
        sockets.sort_by(|a, b| {
            a.protocol
                .cmp(&b.protocol)
                .then_with(|| a.local_address.cmp(&b.local_address))
                .then_with(|| a.local_port.cmp(&b.local_port))
                .then_with(|| a.pid.cmp(&b.pid))
        });
        sockets
    }
}

/// Result of one socket collection attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketSnapshot {
    /// Snapshot collection timestamp in UTC.
    pub collected_at: DateTime<Utc>,
    /// Platform that produced this snapshot.
    pub platform: Platform,
    /// Socket rows and per-table coverage status.
    pub sockets: CollectorOutput<Vec<SocketEntry>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn bind_scope_classifies_ipv4_and_ipv6() {
        assert_eq!(
            classify_bind_scope(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            BindScope::Loopback
        );
        assert_eq!(
            classify_bind_scope(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))),
            BindScope::Unspecified
        );
        assert_eq!(
            classify_bind_scope(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
            BindScope::Private
        );
        assert_eq!(
            classify_bind_scope(IpAddr::V4(Ipv4Addr::new(172, 20, 0, 1))),
            BindScope::Private
        );
        assert_eq!(
            classify_bind_scope(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
            BindScope::Private
        );
        assert_eq!(
            classify_bind_scope(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1))),
            BindScope::LinkLocal
        );
        assert_eq!(
            classify_bind_scope(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
            BindScope::Public
        );
        assert_eq!(
            classify_bind_scope(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            BindScope::Loopback
        );
        assert_eq!(
            classify_bind_scope(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            BindScope::Unspecified
        );
        assert_eq!(
            classify_bind_scope("fe80::1".parse().expect("addr")),
            BindScope::LinkLocal
        );
        assert_eq!(
            classify_bind_scope("fd00::1".parse().expect("addr")),
            BindScope::Private
        );
        assert_eq!(
            classify_bind_scope("2001:db8::1".parse().expect("addr")),
            BindScope::Public
        );
        assert!(BindScope::Unspecified.is_non_loopback());
        assert!(!BindScope::Loopback.is_non_loopback());
    }

    #[test]
    fn windows_tcp_state_mapping() {
        assert_eq!(SocketState::from_windows(2), SocketState::Listen);
        assert_eq!(SocketState::from_windows(5), SocketState::Established);
        assert_eq!(SocketState::from_windows(11), SocketState::TimeWait);
        assert_eq!(SocketState::from_windows(99), SocketState::Unknown);
    }

    #[test]
    fn linux_tcp_state_mapping() {
        assert_eq!(SocketState::from_linux(0x0A), SocketState::Listen);
        assert_eq!(SocketState::from_linux(0x01), SocketState::Established);
        assert_eq!(SocketState::from_linux(0x06), SocketState::TimeWait);
        assert_eq!(SocketState::from_linux(0x07), SocketState::Closed);
        assert_eq!(SocketState::from_linux(0x08), SocketState::CloseWait);
        assert_eq!(SocketState::from_linux(0x09), SocketState::LastAck);
        assert_eq!(SocketState::from_linux(0x0B), SocketState::Closing);
        assert_eq!(SocketState::from_linux(99), SocketState::Unknown);
    }

    #[test]
    fn entity_key_and_endpoint_are_stable() {
        let entry = SocketEntry {
            protocol: SocketProtocol::Tcp,
            local_address: "0.0.0.0".parse().expect("addr"),
            local_port: 445,
            remote_address: None,
            remote_port: None,
            state: SocketState::Listen,
            pid: Some(4),
            process_name: Some("System".to_owned()),
            is_listening: true,
        };
        assert_eq!(entry.entity_key(), "tcp|0.0.0.0:445");
        assert_eq!(entry.endpoint(), "0.0.0.0:445");
        assert_eq!(entry.bind_scope(), BindScope::Unspecified);

        let v6 = SocketEntry {
            protocol: SocketProtocol::Tcp,
            local_address: "::1".parse().expect("addr"),
            local_port: 8080,
            remote_address: None,
            remote_port: None,
            state: SocketState::Listen,
            pid: None,
            process_name: None,
            is_listening: true,
        };
        assert_eq!(v6.entity_key(), "tcp|::1:8080");
        assert_eq!(v6.endpoint(), "[::1]:8080");
    }

    #[test]
    fn listening_only_filters_and_sorts() {
        let make = |port: u16, listening: bool| SocketEntry {
            protocol: SocketProtocol::Tcp,
            local_address: "127.0.0.1".parse().expect("addr"),
            local_port: port,
            remote_address: None,
            remote_port: None,
            state: if listening {
                SocketState::Listen
            } else {
                SocketState::Established
            },
            pid: None,
            process_name: None,
            is_listening: listening,
        };
        let result =
            SocketEntry::listening_only(vec![make(9000, true), make(80, true), make(1, false)]);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].local_port, 80);
        assert_eq!(result[1].local_port, 9000);
    }
}
