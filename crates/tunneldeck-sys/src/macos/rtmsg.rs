//! Parser for the routing messages of `sysctl(NET_RT_DUMP)`.
//!
//! Each message is an `rt_msghdr` followed by the socket addresses named in
//! `rtm_addrs`, each padded to four bytes. Netmasks come truncated: trailing
//! zero bytes are left out, down to a length of zero for the default route.

// Only the sysctl caller and the tests use this.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::net::Ipv4Addr;

use tunneldeck_core::cidr::{Ipv4Cidr, prefix_of_mask};
use tunneldeck_core::routes::{Gateway, Route, RouteFlags};

/// `sizeof(struct rt_msghdr)`
pub const HEADER: usize = 92;
pub const VERSION: u8 = 5;
const AF_INET: u8 = 2;
const AF_LINK: u8 = 18;

const RTF_UP: u32 = 0x1;
const RTF_GATEWAY: u32 = 0x2;
const RTF_HOST: u32 = 0x4;
const RTF_STATIC: u32 = 0x800;
const RTF_WASCLONED: u32 = 0x2_0000;
const RTF_IFSCOPE: u32 = 0x100_0000;

const RTAX_DST: usize = 0;
const RTAX_GATEWAY: usize = 1;
const RTAX_NETMASK: usize = 2;
const RTAX_MAX: usize = 8;

#[derive(Debug, PartialEq, Eq)]
pub struct Malformed(pub &'static str);

/// Parses a whole dump; `iface_name` maps an interface index to its name.
/// Messages of another version or without an IPv4 destination are skipped.
pub fn parse(mut buf: &[u8], iface_name: impl Fn(u16) -> Option<String>) -> Result<Vec<Route>, Malformed> {
    let mut routes = Vec::new();
    while !buf.is_empty() {
        let len = usize::from(u16_at(buf, 0).ok_or(Malformed("truncated message length"))?);
        if len < 4 || len > buf.len() {
            return Err(Malformed("message length out of bounds"));
        }
        let (msg, rest) = buf.split_at(len);
        buf = rest;
        if msg[2] != VERSION {
            continue;
        }
        if len < HEADER {
            return Err(Malformed("message shorter than its header"));
        }
        routes.extend(parse_message(msg, &iface_name)?);
    }
    Ok(routes)
}

fn parse_message(msg: &[u8], iface_name: impl Fn(u16) -> Option<String>) -> Result<Option<Route>, Malformed> {
    let index = u16_at(msg, 4).unwrap_or(0);
    let flags = u32_at(msg, 8).unwrap_or(0);
    let present = u32_at(msg, 12).unwrap_or(0);
    let addrs = addresses(&msg[HEADER..], present)?;

    let Some(dest) = addrs[RTAX_DST].filter(|a| family(a) == AF_INET).map(ipv4) else {
        return Ok(None);
    };
    let prefix = match addrs[RTAX_NETMASK] {
        _ if flags & RTF_HOST != 0 => 32,
        Some(mask) => match prefix_of_mask(ipv4(mask)) {
            Some(p) => p,
            None => return Ok(None),
        },
        None if dest.is_unspecified() => 0,
        None => 32,
    };
    let Ok(dest) = Ipv4Cidr::containing(dest, prefix) else {
        return Ok(None);
    };
    let iface = iface_name(index).unwrap_or_else(|| format!("#{index}"));
    let gateway = match addrs[RTAX_GATEWAY] {
        Some(a) if family(a) == AF_INET => Gateway::Addr(ipv4(a)),
        Some(a) if family(a) == AF_LINK => Gateway::Link(iface.clone()),
        _ => Gateway::None,
    };
    let has = |flag| flags & flag != 0;
    Ok(Some(Route {
        dest,
        gateway,
        iface,
        flags: RouteFlags {
            up: has(RTF_UP),
            gateway: has(RTF_GATEWAY),
            host: has(RTF_HOST),
            static_: has(RTF_STATIC),
            cloned: has(RTF_WASCLONED),
            ifscope: has(RTF_IFSCOPE),
        },
    }))
}

fn addresses(mut buf: &[u8], present: u32) -> Result<[Option<&[u8]>; RTAX_MAX], Malformed> {
    let mut out = [None; RTAX_MAX];
    for (i, slot) in out.iter_mut().enumerate() {
        if present & (1 << i) == 0 {
            continue;
        }
        let len = usize::from(*buf.first().ok_or(Malformed("missing address"))?);
        if len > buf.len() {
            return Err(Malformed("address out of bounds"));
        }
        *slot = Some(&buf[..len]);
        // an empty address still takes one slot of padding
        let padded = len.max(1).next_multiple_of(4);
        buf = &buf[padded.min(buf.len())..];
    }
    Ok(out)
}

fn family(addr: &[u8]) -> u8 {
    addr.get(1).copied().unwrap_or(0)
}

/// `sin_addr` of a `sockaddr_in`, with the bytes left out read as zero.
fn ipv4(addr: &[u8]) -> Ipv4Addr {
    let byte = |i: usize| addr.get(i).copied().unwrap_or(0);
    Ipv4Addr::new(byte(4), byte(5), byte(6), byte(7))
}

fn u16_at(buf: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(buf.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(buf.get(at..at + 4)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sin(addr: &str) -> Vec<u8> {
        let mut v = vec![16, AF_INET, 0, 0];
        v.extend(addr.parse::<Ipv4Addr>().unwrap().octets());
        v.resize(16, 0);
        v
    }

    /// A netmask as the kernel sends it, without its trailing zeros.
    fn mask(addr: &str) -> Vec<u8> {
        let octets = addr.parse::<Ipv4Addr>().unwrap().octets();
        let used = octets.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
        if used == 0 {
            return vec![0];
        }
        let mut v = vec![(4 + used) as u8, 0, 0, 0];
        v.extend(&octets[..used]);
        v
    }

    fn link() -> Vec<u8> {
        let mut v = vec![20, AF_LINK];
        v.resize(20, 0);
        v
    }

    fn message(index: u16, flags: u32, addrs: &[(usize, Vec<u8>)]) -> Vec<u8> {
        let mut m = vec![0; HEADER];
        m[2] = VERSION;
        m[4..6].copy_from_slice(&index.to_ne_bytes());
        m[8..12].copy_from_slice(&flags.to_ne_bytes());
        let present = addrs.iter().fold(0u32, |acc, (i, _)| acc | 1 << i);
        m[12..16].copy_from_slice(&present.to_ne_bytes());
        for (_, a) in addrs {
            m.extend(a);
            m.resize(m.len().next_multiple_of(4), 0);
        }
        let len = m.len() as u16;
        m[..2].copy_from_slice(&len.to_ne_bytes());
        m
    }

    fn names(index: u16) -> Option<String> {
        match index {
            4 => Some("en0".into()),
            9 => Some("utun4".into()),
            _ => None,
        }
    }

    #[test]
    fn parses_each_kind_of_route() {
        let mut dump = message(4, RTF_UP | RTF_GATEWAY | RTF_STATIC,
            &[(RTAX_DST, sin("0.0.0.0")), (RTAX_GATEWAY, sin("192.168.50.1")), (RTAX_NETMASK, mask("0.0.0.0"))]);
        dump.extend(message(9, RTF_UP | RTF_STATIC,
            &[(RTAX_DST, sin("172.16.0.0")), (RTAX_GATEWAY, link()), (RTAX_NETMASK, mask("255.240.0.0"))]));
        dump.extend(message(4, RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_STATIC,
            &[(RTAX_DST, sin("192.168.77.5")), (RTAX_GATEWAY, sin("192.168.50.1"))]));
        dump.extend(message(4, RTF_UP | RTF_HOST | RTF_WASCLONED,
            &[(RTAX_DST, sin("192.168.50.20")), (RTAX_GATEWAY, link())]));
        dump.extend(message(77, RTF_UP | RTF_IFSCOPE,
            &[(RTAX_DST, sin("0.0.0.0")), (RTAX_GATEWAY, link()), (RTAX_NETMASK, mask("0.0.0.0")), (4, link()), (5, sin("10.0.0.1"))]));

        let r = parse(&dump, names).unwrap();
        let shown: Vec<_> = r.iter().map(|r| format!("{} {}", r.dest, r.iface)).collect();
        assert_eq!(shown, [
            "0.0.0.0/0 en0", "172.16.0.0/12 utun4", "192.168.77.5/32 en0", "192.168.50.20/32 en0", "0.0.0.0/0 #77",
        ]);
        assert_eq!(r[0].gateway, Gateway::Addr("192.168.50.1".parse().unwrap()));
        assert_eq!(r[1].gateway, Gateway::Link("utun4".into()));
        assert!(r[0].flags.static_ && r[2].flags.host && r[3].flags.cloned && r[4].flags.ifscope);
    }

    #[test]
    fn same_network_address_different_masks() {
        let mut dump = Vec::new();
        for m in ["255.255.0.0", "255.255.255.0"] {
            dump.extend(message(9, RTF_UP,
                &[(RTAX_DST, sin("192.168.0.0")), (RTAX_GATEWAY, link()), (RTAX_NETMASK, mask(m))]));
        }
        let r = parse(&dump, names).unwrap();
        assert_eq!(r.iter().map(|r| r.dest.prefix()).collect::<Vec<_>>(), [16, 24]);
    }

    #[test]
    fn skips_what_is_not_an_ipv4_route() {
        let mut other = message(4, RTF_UP, &[(RTAX_DST, sin("10.0.0.0"))]);
        other[2] = VERSION + 1;
        let mut v6 = vec![28, 30];
        v6.resize(28, 0);
        other.extend(message(4, RTF_UP, &[(RTAX_DST, v6)]));
        assert_eq!(parse(&other, names), Ok(vec![]));
        assert_eq!(parse(&[], names), Ok(vec![]));
    }

    #[test]
    fn malformed_dumps_never_panic() {
        let good = message(4, RTF_UP,
            &[(RTAX_DST, sin("10.0.0.0")), (RTAX_GATEWAY, link()), (RTAX_NETMASK, mask("255.0.0.0"))]);
        for cut in 1..good.len() {
            assert!(parse(&good[..cut], names).is_err(), "cut at {cut}");
            // and with a length that matches what is left
            let mut short = good[..cut].to_vec();
            if cut >= 2 {
                short[..2].copy_from_slice(&(cut as u16).to_ne_bytes());
                let _ = parse(&short, names);
            }
        }
        assert!(parse(&[0, 0, VERSION, 0], names).is_err());
        let mut lying = message(4, RTF_UP, &[(RTAX_DST, sin("10.0.0.0"))]);
        lying[HEADER] = 200;
        assert!(parse(&lying, names).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn header_matches_the_system() {
        assert_eq!(HEADER, size_of::<libc::rt_msghdr>());
        assert_eq!(i32::from(VERSION), libc::RTM_VERSION);
        assert_eq!(i32::from(AF_LINK), libc::AF_LINK);
        assert_eq!(RTF_WASCLONED as i32, libc::RTF_WASCLONED);
        assert_eq!(RTF_IFSCOPE as i32, libc::RTF_IFSCOPE);
    }
}
