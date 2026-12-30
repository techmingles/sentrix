//! Linux network interface inventory using `getifaddrs` plus `/sys/class/net`.
//!
//! `getifaddrs` supplies interface names, flags, IP addresses, and netmasks.
//! `/sys/class/net/<iface>` supplies the MAC address and MTU. No packet,
//! traffic, or neighbor data is read.

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use super::parsers;
use crate::model::{
    CollectorError, CollectorOutput, InterfaceAddress, MAX_TEXT_FIELD_CHARS, NetworkInterface,
    clean_text,
};

const MAX_INTERFACES: usize = 256;
const MAX_ADDRESSES_PER_INTERFACE: usize = 64;

struct IfAddrsGuard(*mut libc::ifaddrs);

impl Drop for IfAddrsGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer was returned by a successful getifaddrs call
            // and has not been freed yet.
            unsafe {
                libc::freeifaddrs(self.0);
            }
        }
    }
}

struct InterfaceBuilder {
    name: String,
    addresses: Vec<InterfaceAddress>,
    is_up: bool,
    is_loopback: bool,
}

pub(super) fn collect_network_interfaces(
    sys_class_net: &Path,
) -> CollectorOutput<Vec<NetworkInterface>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a valid out-pointer; getifaddrs writes a null-terminated
    // list on success and requires freeifaddrs otherwise.
    let rc = unsafe { libc::getifaddrs(&mut head) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        return CollectorOutput::failed(
            "interface_enumeration_failed",
            format!("getifaddrs failed: {err}"),
        );
    }
    let _guard = IfAddrsGuard(head);

    let mut by_name: BTreeMap<String, InterfaceBuilder> = BTreeMap::new();
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: cursor is non-null and points to a valid ifaddrs node owned
        // by the list until `_guard` frees it.
        let entry = unsafe { &*cursor };
        let raw_name = if entry.ifa_name.is_null() {
            String::new()
        } else {
            // SAFETY: ifa_name is a NUL-terminated string supplied by libc.
            unsafe { CStr::from_ptr(entry.ifa_name) }
                .to_string_lossy()
                .into_owned()
        };
        let name = clean_text(&raw_name, MAX_TEXT_FIELD_CHARS);

        if !name.is_empty() && (by_name.contains_key(&name) || by_name.len() < MAX_INTERFACES) {
            let builder = by_name
                .entry(name.clone())
                .or_insert_with(|| InterfaceBuilder {
                    name,
                    addresses: Vec::new(),
                    is_up: false,
                    is_loopback: false,
                });

            let flags = entry.ifa_flags;
            if flags & (libc::IFF_UP as libc::c_uint) != 0 {
                builder.is_up = true;
            }
            if flags & (libc::IFF_LOOPBACK as libc::c_uint) != 0 {
                builder.is_loopback = true;
            }

            if let Some((address, prefix_length)) = address_from_entry(entry) {
                if builder.addresses.len() < MAX_ADDRESSES_PER_INTERFACE {
                    builder.addresses.push(InterfaceAddress {
                        address,
                        prefix_length,
                    });
                }
            }
        }

        cursor = entry.ifa_next;
    }

    let sysfs_available = fs::read_dir(sys_class_net).is_ok();
    let mut interfaces = Vec::with_capacity(by_name.len());

    for (_, mut builder) in by_name {
        let interface_dir = sys_class_net.join(&builder.name);
        let mac_address = read_sysfs_trimmed(&interface_dir.join("address"))
            .and_then(|raw| parsers::parse_mac_address(&raw));
        let mtu =
            read_sysfs_trimmed(&interface_dir.join("mtu")).and_then(|raw| raw.parse::<u32>().ok());

        builder.addresses.sort_by(|left, right| {
            left.address
                .cmp(&right.address)
                .then(left.prefix_length.cmp(&right.prefix_length))
        });
        builder.addresses.dedup();

        interfaces.push(NetworkInterface {
            name: builder.name,
            description: None,
            mac_address,
            addresses: builder.addresses,
            is_up: builder.is_up,
            is_loopback: builder.is_loopback,
            mtu,
        });
    }

    if sysfs_available {
        CollectorOutput::success(interfaces)
    } else {
        CollectorOutput::partial(
            interfaces,
            vec![CollectorError::new(
                "sysfs_unavailable",
                format!(
                    "cannot read {}; MAC addresses and MTU values are unavailable",
                    sys_class_net.display()
                ),
            )],
        )
    }
}

fn address_from_entry(entry: &libc::ifaddrs) -> Option<(IpAddr, Option<u8>)> {
    if entry.ifa_addr.is_null() {
        return None;
    }
    // SAFETY: ifa_addr is non-null and points to a sockaddr whose first field
    // is the address family.
    let family = unsafe { i32::from((*entry.ifa_addr).sa_family) };
    match family {
        libc::AF_INET => {
            // SAFETY: family AF_INET guarantees a sockaddr_in layout.
            let address = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
            let ip = Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes());
            Some((IpAddr::V4(ip), netmask_v4(entry.ifa_netmask)))
        }
        libc::AF_INET6 => {
            // SAFETY: family AF_INET6 guarantees a sockaddr_in6 layout.
            let address = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in6>() };
            let ip = Ipv6Addr::from(address.sin6_addr.s6_addr);
            Some((IpAddr::V6(ip), netmask_v6(entry.ifa_netmask)))
        }
        _ => None,
    }
}

fn netmask_v4(ptr: *mut libc::sockaddr) -> Option<u8> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: non-null ifa_netmask points to a sockaddr; verify the family
    // before reading the sockaddr_in fields.
    let family = unsafe { i32::from((*ptr).sa_family) };
    if family != libc::AF_INET {
        return None;
    }
    // SAFETY: family AF_INET guarantees a sockaddr_in layout.
    let mask = unsafe { &*ptr.cast::<libc::sockaddr_in>() };
    Some(parsers::prefix_len_v4(Ipv4Addr::from(
        mask.sin_addr.s_addr.to_ne_bytes(),
    )))
}

fn netmask_v6(ptr: *mut libc::sockaddr) -> Option<u8> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: non-null ifa_netmask points to a sockaddr; verify the family
    // before reading the sockaddr_in6 fields.
    let family = unsafe { i32::from((*ptr).sa_family) };
    if family != libc::AF_INET6 {
        return None;
    }
    // SAFETY: family AF_INET6 guarantees a sockaddr_in6 layout.
    let mask = unsafe { &*ptr.cast::<libc::sockaddr_in6>() };
    Some(parsers::prefix_len_v6(Ipv6Addr::from(
        mask.sin6_addr.s6_addr,
    )))
}

fn read_sysfs_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::CollectorStatus;
    use std::path::PathBuf;

    fn fixture_net() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/linux/sys/class/net")
    }

    #[test]
    fn sysfs_fixture_attributes_are_parsed() {
        let net = fixture_net();
        let eth0 = net.join("eth0");
        assert_eq!(
            read_sysfs_trimmed(&eth0.join("address"))
                .and_then(|raw| parsers::parse_mac_address(&raw))
                .as_deref(),
            Some("00:1a:2b:3c:4d:5e")
        );
        assert_eq!(
            read_sysfs_trimmed(&eth0.join("mtu")).and_then(|raw| raw.parse::<u32>().ok()),
            Some(1500)
        );

        let lo = net.join("lo");
        assert_eq!(
            read_sysfs_trimmed(&lo.join("address"))
                .and_then(|raw| parsers::parse_mac_address(&raw)),
            None
        );
        assert_eq!(
            read_sysfs_trimmed(&lo.join("mtu")).and_then(|raw| raw.parse::<u32>().ok()),
            Some(65536)
        );
    }

    #[test]
    fn ipv4_sockaddr_and_netmask_are_converted() {
        let mut address: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        address.sin_family = libc::AF_INET as libc::sa_family_t;
        address.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);

        let mut mask: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        mask.sin_family = libc::AF_INET as libc::sa_family_t;
        mask.sin_addr.s_addr = u32::from_ne_bytes([255, 255, 255, 0]);

        let mut entry: libc::ifaddrs = unsafe { std::mem::zeroed() };
        entry.ifa_addr = (&mut address as *mut libc::sockaddr_in).cast();
        entry.ifa_netmask = (&mut mask as *mut libc::sockaddr_in).cast();

        let parsed = address_from_entry(&entry).expect("ipv4 address");
        assert_eq!(parsed.0, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(parsed.1, Some(24));
    }

    #[test]
    fn ipv6_sockaddr_and_netmask_are_converted() {
        let mut address: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        address.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        address.sin6_addr.s6_addr = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

        let mut mask: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        mask.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        mask.sin6_addr.s6_addr = [0xff; 16];

        let mut entry: libc::ifaddrs = unsafe { std::mem::zeroed() };
        entry.ifa_addr = (&mut address as *mut libc::sockaddr_in6).cast();
        entry.ifa_netmask = (&mut mask as *mut libc::sockaddr_in6).cast();

        let parsed = address_from_entry(&entry).expect("ipv6 address");
        assert_eq!(parsed.0, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(parsed.1, Some(128));
    }

    #[test]
    fn missing_sysfs_degrades_to_partial() {
        let output = collect_network_interfaces(Path::new("definitely-missing-sys-class-net"));
        assert_eq!(output.status, CollectorStatus::Partial);
        assert_eq!(output.errors[0].code, "sysfs_unavailable");
        assert!(
            !output.data.is_empty(),
            "getifaddrs still returns interfaces"
        );
    }
}
