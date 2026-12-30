//! Windows network interface inventory using `GetAdaptersAddresses`.
//!
//! Collects interface names, descriptions, MAC addresses, IP addresses with
//! on-link prefix lengths, operational state, and MTU. No traffic or packet
//! data is touched.

use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
    IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_UNICAST_ADDRESS_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};

use crate::model::{
    CollectorOutput, InterfaceAddress, MAX_TEXT_FIELD_CHARS, NetworkInterface, clean_optional,
    clean_text,
};

const MAX_ADAPTERS: usize = 256;
const MAX_ADDRESSES_PER_ADAPTER: usize = 64;
const MAX_ADAPTER_CALL_ATTEMPTS: usize = 4;
const MAX_WIDE_STRING_UNITS: usize = 4096;

pub(super) fn collect_network_interfaces() -> CollectorOutput<Vec<NetworkInterface>> {
    match enumerate_adapters() {
        Ok(adapters) => CollectorOutput::success(adapters),
        Err(code) => CollectorOutput::failed(
            "network_enumeration_failed",
            format!("GetAdaptersAddresses failed with Windows error {code}"),
        ),
    }
}

fn enumerate_adapters() -> Result<Vec<NetworkInterface>, u32> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let family = u32::from(AF_UNSPEC);

    let mut size: u32 = 0;
    // SAFETY: null buffer with zero size is the documented size-query call.
    let mut result = unsafe {
        GetAdaptersAddresses(
            family,
            flags,
            std::ptr::null(),
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if result == NO_ERROR && size == 0 {
        return Ok(Vec::new());
    }
    if result != ERROR_BUFFER_OVERFLOW {
        return Err(result);
    }

    // Use usize words so the buffer satisfies the alignment of
    // IP_ADAPTER_ADDRESSES_LH.
    let mut buffer: Vec<usize> = Vec::new();
    for _ in 0..MAX_ADAPTER_CALL_ATTEMPTS {
        let word_size = size_of::<usize>();
        let words = usize::try_from(size)
            .map_err(|_| result)?
            .div_ceil(word_size);
        buffer = vec![0usize; words];
        let mut buffer_size = u32::try_from(buffer.len() * word_size).map_err(|_| result)?;

        // SAFETY: buffer is suitably aligned and has at least `size` writable
        // bytes; the API writes at most `buffer_size` bytes.
        result = unsafe {
            GetAdaptersAddresses(
                family,
                flags,
                std::ptr::null(),
                buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut buffer_size,
            )
        };
        if result == NO_ERROR {
            break;
        }
        if result != ERROR_BUFFER_OVERFLOW {
            return Err(result);
        }
        size = buffer_size;
    }

    if result != NO_ERROR {
        return Err(result);
    }

    // SAFETY: on success the buffer holds a valid linked list of adapters.
    Ok(parse_adapters(
        buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
    ))
}

fn parse_adapters(mut current: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<NetworkInterface> {
    let mut adapters = Vec::new();

    while !current.is_null() && adapters.len() < MAX_ADAPTERS {
        // SAFETY: `current` points into the OS-populated adapter buffer and is
        // non-null. The buffer outlives this call.
        let adapter = unsafe { &*current };

        let raw_name = pwstr_to_string(adapter.FriendlyName);
        let cleaned_name = clean_text(&raw_name, MAX_TEXT_FIELD_CHARS);
        let name = if cleaned_name.is_empty() {
            "unnamed-adapter".to_owned()
        } else {
            cleaned_name
        };

        let raw_description = pwstr_to_string(adapter.Description);
        let description = clean_optional(Some(raw_description.as_str()), MAX_TEXT_FIELD_CHARS);

        let mac_len = usize::try_from(adapter.PhysicalAddressLength)
            .unwrap_or(0)
            .min(adapter.PhysicalAddress.len());
        let mac_address = format_mac(&adapter.PhysicalAddress[..mac_len]);

        let addresses = collect_unicast_addresses(adapter.FirstUnicastAddress);
        let is_loopback =
            !addresses.is_empty() && addresses.iter().all(|entry| entry.address.is_loopback());

        adapters.push(NetworkInterface {
            name,
            description,
            mac_address,
            addresses,
            is_up: adapter.OperStatus == IfOperStatusUp,
            is_loopback,
            mtu: Some(adapter.Mtu),
        });

        current = adapter.Next;
    }

    adapters
}

fn collect_unicast_addresses(
    mut current: *mut IP_ADAPTER_UNICAST_ADDRESS_LH,
) -> Vec<InterfaceAddress> {
    let mut addresses = Vec::new();

    while !current.is_null() && addresses.len() < MAX_ADDRESSES_PER_ADAPTER {
        // SAFETY: `current` is an OS-provided linked-list node.
        let entry = unsafe { &*current };
        if let Some(address) = sockaddr_to_ip(
            entry.Address.lpSockaddr.cast_const(),
            entry.Address.iSockaddrLength,
        ) {
            addresses.push(InterfaceAddress {
                address,
                prefix_length: Some(entry.OnLinkPrefixLength),
            });
        }
        current = entry.Next;
    }

    addresses
}

fn sockaddr_to_ip(ptr: *const SOCKADDR, length: i32) -> Option<IpAddr> {
    if ptr.is_null() || length < size_of::<u16>() as i32 {
        return None;
    }

    // SAFETY: `ptr` is non-null and points to at least a sockaddr family field.
    let family = unsafe { (*ptr).sa_family };
    match family {
        AF_INET if length >= size_of::<SOCKADDR_IN>() as i32 => {
            // SAFETY: length check guarantees a full SOCKADDR_IN is present.
            let sockaddr = unsafe { &*ptr.cast::<SOCKADDR_IN>() };
            // SAFETY: S_un.S_addr is the active IPv4 union member.
            let raw = unsafe { sockaddr.sin_addr.S_un.S_addr };
            Some(IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())))
        }
        AF_INET6 if length >= size_of::<SOCKADDR_IN6>() as i32 => {
            // SAFETY: length check guarantees a full SOCKADDR_IN6 is present.
            let sockaddr = unsafe { &*ptr.cast::<SOCKADDR_IN6>() };
            // SAFETY: `u.Byte` is the byte-array view of the IPv6 union.
            let bytes = unsafe { sockaddr.sin6_addr.u.Byte };
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }

    let mut len = 0usize;
    while len < MAX_WIDE_STRING_UNITS {
        // SAFETY: OS-provided NUL-terminated string; scan is capped.
        let unit = unsafe { *ptr.add(len) };
        if unit == 0 {
            break;
        }
        len += 1;
    }

    if len == 0 {
        return String::new();
    }
    // SAFETY: `len` initialized UTF-16 units precede the NUL terminator (or cap).
    let units = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(units)
}

fn format_mac(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 6 && bytes.len() != 8 {
        return None;
    }
    if bytes.iter().all(|&byte| byte == 0) {
        return None;
    }

    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 3);
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            out.push(':');
        }
        let _ = write!(out, "{byte:02x}");
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_formatting_is_lowercase_and_validated() {
        assert_eq!(
            format_mac(&[0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E]).as_deref(),
            Some("00:1a:2b:3c:4d:5e")
        );
        assert_eq!(
            format_mac(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]).as_deref(),
            Some("01:02:03:04:05:06:07:08")
        );
        assert_eq!(format_mac(&[0; 6]), None);
        assert_eq!(format_mac(&[]), None);
        assert_eq!(format_mac(&[1, 2, 3]), None);
    }

    #[test]
    fn wide_strings_stop_at_nul_or_cap() {
        let units = [b'E' as u16, b't' as u16, b'h' as u16, 0, b'X' as u16];
        assert_eq!(pwstr_to_string(units.as_ptr()), "Eth");
        assert_eq!(pwstr_to_string(std::ptr::null()), "");
        let no_nul = vec![b'a' as u16; MAX_WIDE_STRING_UNITS + 10];
        assert_eq!(
            pwstr_to_string(no_nul.as_ptr()).chars().count(),
            MAX_WIDE_STRING_UNITS
        );
    }

    #[test]
    fn sockaddr_ipv4_is_parsed() {
        use windows_sys::Win32::Networking::WinSock::{IN_ADDR, IN_ADDR_0};

        let sockaddr = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes([127, 0, 0, 1]),
                },
            },
            ..SOCKADDR_IN::default()
        };
        let addr = sockaddr_to_ip(
            (&sockaddr as *const SOCKADDR_IN).cast::<SOCKADDR>(),
            size_of::<SOCKADDR_IN>() as i32,
        );
        assert_eq!(addr, Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    }

    #[test]
    fn sockaddr_ipv6_is_parsed() {
        use windows_sys::Win32::Networking::WinSock::{IN6_ADDR, IN6_ADDR_0};

        let sockaddr = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_addr: IN6_ADDR {
                u: IN6_ADDR_0 {
                    Byte: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                },
            },
            ..SOCKADDR_IN6::default()
        };
        let addr = sockaddr_to_ip(
            (&sockaddr as *const SOCKADDR_IN6).cast::<SOCKADDR>(),
            size_of::<SOCKADDR_IN6>() as i32,
        );
        assert_eq!(addr, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn sockaddr_rejects_null_short_and_unknown_family() {
        assert_eq!(sockaddr_to_ip(std::ptr::null(), 16), None);

        let sockaddr = SOCKADDR_IN {
            sin_family: AF_INET,
            ..SOCKADDR_IN::default()
        };
        assert_eq!(
            sockaddr_to_ip((&sockaddr as *const SOCKADDR_IN).cast::<SOCKADDR>(), 2,),
            None
        );

        let unknown = SOCKADDR {
            sa_family: 999,
            ..SOCKADDR::default()
        };
        assert_eq!(sockaddr_to_ip(&unknown, size_of::<SOCKADDR>() as i32), None);
    }
}
