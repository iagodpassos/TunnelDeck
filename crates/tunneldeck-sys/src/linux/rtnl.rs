//! Linux's routing messages (rtnetlink), built and read as bytes.
//!
//! Each message is an `nlmsghdr` followed by its body: a fixed struct
//! (`rtmsg`, `ifinfomsg`, `ifaddrmsg`), then attributes (`rtattr`), each
//! padded to four bytes. Numbers are in the machine's own byte order. Plain
//! byte handling, tested on every system; the socket is in `netlink.rs`.

// Only the socket's caller and the tests use this.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::net::Ipv4Addr;

use tunneldeck_core::cidr::Ipv4Cidr;
use tunneldeck_core::routes::{Gateway, Route, RouteFlags};

// <linux/netlink.h>
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_DUMP: u16 = 0x300;
const HEADER: usize = 16;

// <linux/rtnetlink.h>, <linux/if_link.h>, <linux/if_addr.h>
pub const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
pub const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;
const RT_TABLE_MAIN: u8 = 254;
const RTN_UNICAST: u8 = 1;
const RTPROT_BOOT: u8 = 3;
const RTPROT_STATIC: u8 = 4;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RT_SCOPE_NOWHERE: u8 = 255;
const RTM_F_CLONED: u32 = 0x200;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const IFLA_XFRM_IF_ID: u16 = 2;
const NLA_F_NESTED: u16 = 0x8000;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFF_UP: u32 = 0x1;
const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;

#[derive(Debug, PartialEq, Eq)]
pub struct Malformed(pub &'static str);

// ---- building

/// A whole request: the header, then `body`.
fn request(kind: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(HEADER + body.len()).unwrap_or(u32::MAX);
    let mut msg = Vec::with_capacity(HEADER + body.len());
    msg.extend_from_slice(&len.to_ne_bytes());
    msg.extend_from_slice(&kind.to_ne_bytes());
    msg.extend_from_slice(&(flags | NLM_F_REQUEST).to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    // the kernel fills in the sender's port
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(body);
    msg
}

fn attr(body: &mut Vec<u8>, kind: u16, data: &[u8]) {
    let len = u16::try_from(4 + data.len()).unwrap_or(u16::MAX);
    body.extend_from_slice(&len.to_ne_bytes());
    body.extend_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(data);
    body.resize(body.len().next_multiple_of(4), 0);
}

/// `struct rtmsg`: family, lengths, tos, table, protocol, scope, type, flags.
fn rtmsg(dst_len: u8, protocol: u8, scope: u8, kind: u8) -> Vec<u8> {
    let mut m = vec![AF_INET, dst_len, 0, 0, RT_TABLE_MAIN, protocol, scope, kind];
    m.extend_from_slice(&0u32.to_ne_bytes());
    m
}

/// Every IPv4 route.
pub fn dump_routes(seq: u32) -> Vec<u8> {
    request(RTM_GETROUTE, NLM_F_DUMP, seq, &rtmsg(0, 0, 0, 0))
}

/// Where a route goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// Straight out of an interface, by its index: a tunnel's route.
    Link(u32),
    /// Through a next hop: a pin, which the kernel finds the interface of.
    Gateway(Ipv4Addr),
}

fn route_attrs(body: &mut Vec<u8>, dest: Ipv4Cidr, via: Via) {
    if !dest.is_default() {
        attr(body, RTA_DST, &dest.addr().octets());
    }
    match via {
        Via::Link(index) => attr(body, RTA_OIF, &index.to_ne_bytes()),
        Via::Gateway(gw) => attr(body, RTA_GATEWAY, &gw.octets()),
    }
}

/// Adds a route to the main table, failing if one to the same destination
/// is there already (as `route add` does on the Mac).
pub fn add_route(seq: u32, dest: Ipv4Cidr, via: Via) -> Vec<u8> {
    // a route out of an interface reaches the hosts on its link directly
    let scope = if matches!(via, Via::Link(_)) { RT_SCOPE_LINK } else { RT_SCOPE_UNIVERSE };
    let mut body = rtmsg(dest.prefix(), RTPROT_STATIC, scope, RTN_UNICAST);
    route_attrs(&mut body, dest, via);
    request(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, seq, &body)
}

/// Deletes the route to `dest` that goes `via`: of any scope, protocol and
/// type, as `ip route del` asks.
pub fn delete_route(seq: u32, dest: Ipv4Cidr, via: Via) -> Vec<u8> {
    let mut body = rtmsg(dest.prefix(), 0, RT_SCOPE_NOWHERE, 0);
    route_attrs(&mut body, dest, via);
    request(RTM_DELROUTE, NLM_F_ACK, seq, &body)
}

fn ifinfomsg(index: u32, flags: u32) -> Vec<u8> {
    // struct ifinfomsg: family, pad, type, index, flags, change
    let mut body = vec![AF_UNSPEC, 0, 0, 0];
    body.extend_from_slice(&index.to_ne_bytes());
    body.extend_from_slice(&flags.to_ne_bytes());
    body.extend_from_slice(&flags.to_ne_bytes());
    body
}

/// Brings an interface up with this MTU.
pub fn link_up(seq: u32, index: u32, mtu: u32) -> Vec<u8> {
    let mut body = ifinfomsg(index, IFF_UP);
    attr(&mut body, IFLA_MTU, &mtu.to_ne_bytes());
    request(RTM_NEWLINK, NLM_F_ACK, seq, &body)
}

/// A new XFRM interface, up, as `ip link add <name> type xfrm if_id <id>`:
/// what is routed into it meets the SAs and policies of that id. It needs
/// no device beneath it.
pub fn add_xfrm(seq: u32, name: &str, if_id: u32, mtu: u32) -> Vec<u8> {
    let mut body = ifinfomsg(0, IFF_UP);
    attr(&mut body, IFLA_IFNAME, &[name.as_bytes(), b"\0"].concat());
    attr(&mut body, IFLA_MTU, &mtu.to_ne_bytes());
    let mut data = Vec::new();
    attr(&mut data, IFLA_XFRM_IF_ID, &if_id.to_ne_bytes());
    let mut info = Vec::new();
    attr(&mut info, IFLA_INFO_KIND, b"xfrm");
    attr(&mut info, IFLA_INFO_DATA | NLA_F_NESTED, &data);
    attr(&mut body, IFLA_LINKINFO | NLA_F_NESTED, &info);
    request(RTM_NEWLINK, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, seq, &body)
}

pub fn delete_link(seq: u32, index: u32) -> Vec<u8> {
    request(RTM_DELLINK, NLM_F_ACK, seq, &ifinfomsg(index, 0))
}

pub fn dump_links(seq: u32) -> Vec<u8> {
    request(RTM_GETLINK, NLM_F_DUMP, seq, &ifinfomsg(0, 0))
}

/// Gives an interface `addr`/32, its peer being itself, as openconnect's
/// vpnc-script does: the routes say what goes through it.
pub fn set_address(seq: u32, index: u32, addr: Ipv4Addr) -> Vec<u8> {
    // struct ifaddrmsg: family, prefix length, flags, scope, index
    let mut body = vec![AF_INET, 32, 0, RT_SCOPE_UNIVERSE];
    body.extend_from_slice(&index.to_ne_bytes());
    attr(&mut body, IFA_LOCAL, &addr.octets());
    attr(&mut body, IFA_ADDRESS, &addr.octets());
    request(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE, seq, &body)
}

// ---- reading

/// An interface of a dump: its index, name and kind ("xfrm", "dummy"; none
/// for a device of its own, such as a network card).
#[derive(Debug, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    pub name: String,
    pub kind: Option<String>,
}

pub fn parse_link(body: &[u8]) -> Option<Link> {
    let index = u32_at(body, 4)?;
    let text = |data: &[u8]| String::from_utf8_lossy(data.split(|&b| b == 0).next().unwrap_or_default()).into_owned();
    let mut name = None;
    let mut kind = None;
    for (key, data) in attrs(body.get(16..)?) {
        match key {
            IFLA_IFNAME => name = Some(text(data)),
            IFLA_LINKINFO => kind = attrs(data).into_iter().find(|(k, _)| *k == IFLA_INFO_KIND).map(|(_, d)| text(d)),
            _ => {}
        }
    }
    Some(Link { index, name: name?, kind })
}

/// One message of a reply.
#[derive(Debug, PartialEq, Eq)]
pub struct Reply<'a> {
    pub kind: u16,
    pub seq: u32,
    pub body: &'a [u8],
}

impl Reply<'_> {
    /// For `NLMSG_ERROR`: 0 for an acknowledgment, else the error number.
    pub fn errno(&self) -> Option<i32> {
        (self.kind == NLMSG_ERROR).then(|| i32_at(self.body, 0).map_or(0, |e| -e))
    }
}

/// The messages in what one read returned.
pub fn replies(mut buf: &[u8]) -> Result<Vec<Reply<'_>>, Malformed> {
    let mut out = Vec::new();
    while buf.len() >= HEADER {
        let len = u32_at(buf, 0).ok_or(Malformed("truncated length"))? as usize;
        if len < HEADER || len > buf.len() {
            return Err(Malformed("message length out of bounds"));
        }
        let kind = u16_at(buf, 4).unwrap_or(0);
        let seq = u32_at(buf, 8).unwrap_or(0);
        out.push(Reply { kind, seq, body: &buf[HEADER..len] });
        buf = &buf[len.next_multiple_of(4).min(buf.len())..];
    }
    Ok(out)
}

/// The attributes of a body, after its fixed part.
fn attrs(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while buf.len() >= 4 {
        let len = usize::from(u16_at(buf, 0).unwrap_or(0));
        if len < 4 || len > buf.len() {
            break;
        }
        out.push((u16_at(buf, 2).unwrap_or(0) & 0x3fff, &buf[4..len]));
        buf = &buf[len.next_multiple_of(4).min(buf.len())..];
    }
    out
}

/// A route of the dump and its metric; `None` for what is not an IPv4
/// unicast route of the main table (local addresses, broadcast, other
/// tables of policy routing).
pub fn parse_route(body: &[u8], iface_name: impl Fn(u32) -> Option<String>) -> Option<(Route, u32)> {
    if body.len() < 12 || body[0] != AF_INET || body[7] != RTN_UNICAST {
        return None;
    }
    let (dst_len, protocol, flags) = (body[1], body[5], u32_at(body, 8)?);
    let mut table = u32::from(body[4]);
    let (mut dst, mut oif, mut gateway, mut metric) = (Ipv4Addr::UNSPECIFIED, None, None, 0);
    for (kind, data) in attrs(&body[12..]) {
        match kind {
            RTA_DST => dst = ipv4(data)?,
            RTA_OIF => oif = u32_at(data, 0),
            RTA_GATEWAY => gateway = Some(ipv4(data)?),
            RTA_PRIORITY => metric = u32_at(data, 0).unwrap_or(0),
            RTA_TABLE => table = u32_at(data, 0)?,
            // several next hops: the first one tells where it goes
            RTA_MULTIPATH => {
                // struct rtnexthop: length, flags, hops, interface index
                oif = oif.or(u32_at(data, 4));
                let len = usize::from(u16_at(data, 0)?).min(data.len());
                if gateway.is_none() && len >= 8 {
                    gateway = attrs(&data[8..len]).into_iter().find(|(k, _)| *k == RTA_GATEWAY).and_then(|(_, d)| ipv4(d));
                }
            }
            _ => {}
        }
    }
    if table != u32::from(RT_TABLE_MAIN) {
        return None;
    }
    let dest = Ipv4Cidr::new(dst, dst_len).ok()?;
    let iface = oif.and_then(&iface_name).unwrap_or_default();
    let flags = RouteFlags {
        up: true,
        gateway: gateway.is_some(),
        host: dst_len == 32,
        static_: matches!(protocol, RTPROT_BOOT | RTPROT_STATIC),
        cloned: flags & RTM_F_CLONED != 0,
        ifscope: false,
    };
    let gateway = match gateway {
        Some(gw) => Gateway::Addr(gw),
        None if !iface.is_empty() => Gateway::Link(iface.clone()),
        None => Gateway::None,
    };
    Some((Route { dest, gateway, iface, flags }, metric))
}

/// The routes of a whole dump. Of two to the same destination, the one
/// with the higher metric is only used when the other goes: it is kept, but
/// not taken by ordinary lookup.
pub fn routes(bodies: &[&[u8]], iface_name: impl Fn(u32) -> Option<String>) -> Vec<Route> {
    let mut found: Vec<(Route, u32)> = bodies.iter().filter_map(|b| parse_route(b, &iface_name)).collect();
    let best = |dest: &Ipv4Cidr, found: &[(Route, u32)]| {
        found.iter().filter(|(r, _)| &r.dest == dest).map(|(_, m)| *m).min().unwrap_or(0)
    };
    let shadowed: Vec<bool> = {
        let mut seen = Vec::new();
        found
            .iter()
            .map(|(r, m)| {
                // equal metrics: the first one wins, as the kernel keeps them
                let lose = *m > best(&r.dest, &found) || seen.contains(&r.dest);
                if !lose {
                    seen.push(r.dest);
                }
                lose
            })
            .collect()
    };
    for ((route, _), shadowed) in found.iter_mut().zip(shadowed) {
        route.flags.ifscope |= shadowed;
    }
    found.into_iter().map(|(r, _)| r).collect()
}

fn ipv4(data: &[u8]) -> Option<Ipv4Addr> {
    let octets: [u8; 4] = data.get(..4)?.try_into().ok()?;
    Some(Ipv4Addr::from(octets))
}

fn u16_at(buf: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(buf.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(buf.get(at..at + 4)?.try_into().ok()?))
}

fn i32_at(buf: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_ne_bytes(buf.get(at..at + 4)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str) -> Ipv4Cidr {
        s.parse().unwrap()
    }

    /// A route as the kernel sends it in a dump.
    fn kernel_route(dest: &str, table: u32, kind: u8, protocol: u8, extra: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let dest = cidr(dest);
        let mut body = rtmsg(dest.prefix(), protocol, RT_SCOPE_UNIVERSE, kind);
        // past 255, the table is in the attribute alone (RT_TABLE_COMPAT)
        body[4] = u8::try_from(table).unwrap_or(252);
        attr(&mut body, RTA_TABLE, &table.to_ne_bytes());
        if !dest.is_default() {
            attr(&mut body, RTA_DST, &dest.addr().octets());
        }
        for (k, d) in extra {
            attr(&mut body, *k, d);
        }
        body
    }

    const MAIN: u32 = RT_TABLE_MAIN as u32;

    fn names(index: u32) -> Option<String> {
        match index {
            1 => Some("lo".into()),
            2 => Some("enp0s5".into()),
            7 => Some("tun0".into()),
            _ => None,
        }
    }

    fn oif(i: u32) -> (u16, Vec<u8>) {
        (RTA_OIF, i.to_ne_bytes().to_vec())
    }

    fn gw(s: &str) -> (u16, Vec<u8>) {
        (RTA_GATEWAY, s.parse::<Ipv4Addr>().unwrap().octets().to_vec())
    }

    fn metric(m: u32) -> (u16, Vec<u8>) {
        (RTA_PRIORITY, m.to_ne_bytes().to_vec())
    }

    #[test]
    fn reads_a_dump() {
        let dump = [
            // DHCP's default route and the LAN, as on the VM
            kernel_route("0.0.0.0/0", MAIN, RTN_UNICAST, 16, &[gw("10.211.55.1"), oif(2), metric(100)]),
            kernel_route("10.211.55.0/24", MAIN, RTN_UNICAST, 2, &[oif(2), metric(100)]),
            // a tunnel's network, added by TunnelDeck
            kernel_route("10.40.0.0/16", MAIN, RTN_UNICAST, RTPROT_STATIC, &[oif(7)]),
            // the local table and another table: not looked at
            kernel_route("127.0.0.1/32", 255, 2, 2, &[oif(1)]),
            kernel_route("0.0.0.0/0", 51820, RTN_UNICAST, 3, &[oif(7)]),
        ];
        let bodies: Vec<&[u8]> = dump.iter().map(Vec::as_slice).collect();
        let routes = routes(&bodies, names);
        assert_eq!(routes.len(), 3);
        assert_eq!(routes[0].dest, cidr("0.0.0.0/0"));
        assert_eq!(routes[0].gateway, Gateway::Addr("10.211.55.1".parse().unwrap()));
        assert_eq!(routes[0].iface, "enp0s5");
        assert!(routes[0].flags.gateway && !routes[0].flags.static_ && routes[0].is_effective());
        assert_eq!(routes[1].gateway, Gateway::Link("enp0s5".into()));
        assert_eq!(routes[2].iface, "tun0");
        assert!(routes[2].flags.static_ && !routes[2].flags.host);
        let snapshot = tunneldeck_core::routes::RouteSnapshot::new(routes);
        assert_eq!(snapshot.physical_default().unwrap().iface, "enp0s5");
        assert_eq!(snapshot.lookup("10.40.1.1".parse().unwrap()).unwrap().iface, "tun0");
    }

    #[test]
    fn a_higher_metric_waits_its_turn() {
        let dump = [
            kernel_route("0.0.0.0/0", MAIN, RTN_UNICAST, 16, &[gw("192.168.1.1"), oif(7), metric(600)]),
            kernel_route("0.0.0.0/0", MAIN, RTN_UNICAST, 16, &[gw("10.211.55.1"), oif(2), metric(100)]),
            kernel_route("10.0.0.0/8", MAIN, RTN_UNICAST, 4, &[oif(2), metric(5)]),
            kernel_route("10.0.0.0/8", MAIN, RTN_UNICAST, 4, &[oif(7), metric(5)]),
        ];
        let bodies: Vec<&[u8]> = dump.iter().map(Vec::as_slice).collect();
        let routes = routes(&bodies, names);
        assert_eq!(routes.iter().map(Route::is_effective).collect::<Vec<_>>(), [false, true, true, false]);
        let snapshot = tunneldeck_core::routes::RouteSnapshot::new(routes);
        assert_eq!(snapshot.physical_default().unwrap().gateway, Gateway::Addr("10.211.55.1".parse().unwrap()));
        assert_eq!(snapshot.exact(&cidr("10.0.0.0/8")).len(), 1);
    }

    #[test]
    fn multipath_takes_the_first_hop() {
        let mut hop = vec![0u8; 8];
        hop[4..8].copy_from_slice(&2u32.to_ne_bytes());
        attr(&mut hop, RTA_GATEWAY, &[10, 211, 55, 1]);
        let len = u16::try_from(hop.len()).unwrap();
        hop[0..2].copy_from_slice(&len.to_ne_bytes());
        let body = kernel_route("10.9.0.0/16", MAIN, RTN_UNICAST, 4, &[(RTA_MULTIPATH, hop)]);
        let (route, _) = parse_route(&body, names).unwrap();
        assert_eq!((route.iface.as_str(), route.gateway), ("enp0s5", Gateway::Addr("10.211.55.1".parse().unwrap())));
    }

    #[test]
    fn skips_what_is_not_a_route_it_can_read() {
        assert!(parse_route(&[], names).is_none());
        let mut v6 = kernel_route("10.1.0.0/16", MAIN, RTN_UNICAST, 4, &[oif(7)]);
        v6[0] = 10;
        assert!(parse_route(&v6, names).is_none());
        // a destination with bits beyond its prefix is not a network
        let mut bad = kernel_route("10.1.0.0/16", MAIN, RTN_UNICAST, 4, &[oif(7)]);
        bad[1] = 8;
        assert!(parse_route(&bad, names).is_none());
        // an attribute running past the end ends the list, not the program
        let mut cut = kernel_route("10.1.0.0/16", MAIN, RTN_UNICAST, 4, &[oif(7)]);
        cut.extend_from_slice(&[200, 0, 4, 0]);
        assert!(parse_route(&cut, names).is_some());
    }

    #[test]
    fn builds_requests() {
        let add = add_route(7, cidr("10.40.0.0/16"), Via::Link(9));
        let sent = replies(&add).unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!((sent[0].kind, sent[0].seq), (RTM_NEWROUTE, 7));
        let flags = u16_at(&add, 6).unwrap();
        assert_eq!(flags, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
        let body = sent[0].body;
        assert_eq!(&body[..8], &[AF_INET, 16, 0, 0, RT_TABLE_MAIN, RTPROT_STATIC, RT_SCOPE_LINK, RTN_UNICAST]);
        let found = attrs(&body[12..]);
        assert_eq!(found, [(RTA_DST, &[10, 40, 0, 0][..]), (RTA_OIF, &9u32.to_ne_bytes()[..])]);

        let pin = delete_route(8, cidr("192.168.0.0/24"), Via::Gateway("10.211.55.1".parse().unwrap()));
        let body = replies(&pin).unwrap()[0].body;
        assert_eq!(&body[..8], &[AF_INET, 24, 0, 0, RT_TABLE_MAIN, 0, RT_SCOPE_NOWHERE, 0]);
        assert_eq!(attrs(&body[12..])[1], (RTA_GATEWAY, &[10, 211, 55, 1][..]));
        // the default route has no destination attribute
        let default = add_route(9, cidr("0.0.0.0/0"), Via::Gateway("10.211.55.1".parse().unwrap()));
        assert_eq!(attrs(&replies(&default).unwrap()[0].body[12..]).len(), 1);

        let up = link_up(10, 9, 1412);
        let body = replies(&up).unwrap()[0].body;
        assert_eq!(u32_at(body, 4), Some(9));
        assert_eq!((u32_at(body, 8), u32_at(body, 12)), (Some(IFF_UP), Some(IFF_UP)));
        assert_eq!(attrs(&body[16..]), [(IFLA_MTU, &1412u32.to_ne_bytes()[..])]);

        let xfrm = add_xfrm(12, "tdipsec0", 0x7464, 1400);
        let flags = u16_at(&xfrm, 6).unwrap();
        assert_eq!(flags, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
        let body = replies(&xfrm).unwrap()[0].body;
        assert_eq!((u32_at(body, 4), u32_at(body, 8)), (Some(0), Some(IFF_UP)));
        let found = attrs(&body[16..]);
        assert_eq!(found[0], (IFLA_IFNAME, &b"tdipsec0\0"[..]));
        assert_eq!(found[1], (IFLA_MTU, &1400u32.to_ne_bytes()[..]));
        assert_eq!(found[2].0, IFLA_LINKINFO);
        let info = attrs(found[2].1);
        assert_eq!(info[0], (IFLA_INFO_KIND, &b"xfrm"[..]));
        assert_eq!(attrs(info[1].1), [(IFLA_XFRM_IF_ID, &0x7464u32.to_ne_bytes()[..])]);
        // nested, as the kernel wants them
        assert_eq!(u16_at(body, 16 + 16 + 8 + 2), Some(IFLA_LINKINFO | NLA_F_NESTED));
        // it reads back what it wrote, as a dump would give it
        let link = parse_link(body).unwrap();
        assert_eq!((link.name.as_str(), link.kind.as_deref()), ("tdipsec0", Some("xfrm")));
        let gone = delete_link(13, 21);
        assert_eq!(u32_at(replies(&gone).unwrap()[0].body, 4), Some(21));
        assert_eq!(parse_link(&ifinfomsg(3, 0)), None);

        let addr = set_address(11, 9, "10.5.0.7".parse().unwrap());
        let body = replies(&addr).unwrap()[0].body;
        assert_eq!(&body[..4], &[AF_INET, 32, 0, RT_SCOPE_UNIVERSE]);
        assert_eq!(attrs(&body[8..]), [(IFA_LOCAL, &[10, 5, 0, 7][..]), (IFA_ADDRESS, &[10, 5, 0, 7][..])]);
    }

    #[test]
    fn reads_acknowledgments_and_errors() {
        let mut body = (-17i32).to_ne_bytes().to_vec();
        body.extend_from_slice(&[0; 16]);
        let mut buf = request(NLMSG_ERROR, 0, 3, &body);
        buf.extend(request(NLMSG_ERROR, 0, 4, &[0; 20]));
        buf.extend(request(NLMSG_DONE, 0, 5, &[0; 4]));
        let replies = replies(&buf).unwrap();
        assert_eq!(replies.iter().map(Reply::errno).collect::<Vec<_>>(), [Some(17), Some(0), None]);
        assert_eq!(replies[2].kind, NLMSG_DONE);
        assert!(super::replies(&buf[..20]).is_err());
        assert_eq!(super::replies(&[]).unwrap(), []);
    }
}
