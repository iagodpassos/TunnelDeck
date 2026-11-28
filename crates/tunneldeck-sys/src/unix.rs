use std::collections::BTreeMap;
use std::ffi::CStr;
use std::net::Ipv4Addr;

use tunneldeck_core::system::Interface;

use crate::{Error, Result};

/// Every interface, with its IPv4 addresses (if any).
pub fn interfaces() -> Result<Vec<Interface>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: on success the list is valid until freeifaddrs, below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(Error::last_os("getifaddrs"));
    }
    let mut found: BTreeMap<String, Vec<Ipv4Addr>> = BTreeMap::new();
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: a non-null node of the list; ifa_name is a C string, and
        // an AF_INET address is a sockaddr_in (read unaligned to be safe).
        unsafe {
            let entry = &*cursor;
            let name = CStr::from_ptr(entry.ifa_name).to_string_lossy().into_owned();
            let addrs = found.entry(name).or_default();
            if !entry.ifa_addr.is_null() && i32::from((*entry.ifa_addr).sa_family) == libc::AF_INET {
                let sin = entry.ifa_addr.cast::<libc::sockaddr_in>().read_unaligned();
                addrs.push(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)));
            }
            cursor = entry.ifa_next;
        }
    }
    // SAFETY: `head` came from getifaddrs and is freed once.
    unsafe { libc::freeifaddrs(head) };
    Ok(found.into_iter().map(|(name, ipv4)| Interface { name, ipv4 }).collect())
}

#[cfg(test)]
mod tests {
    #[test]
    fn finds_loopback() {
        let all = super::interfaces().unwrap();
        assert!(all.iter().any(|i| i.name.starts_with("lo") && i.ipv4.contains(&std::net::Ipv4Addr::LOCALHOST)));
    }
}
