//! A read-only picture of the IPv4 routing table.
//!
//! The scripts asked `route get` who owned a network, which answers with the
//! route a packet would take: when a client network shares its network
//! address with a broader catch-all (`192.168.0.0/24` under
//! `192.168.0.0/16`) it returns the broader one. Here the whole table is read
//! and compared by exact destination and mask instead.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::cidr::Ipv4Cidr;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Gateway {
    /// Next hop by address.
    Addr(Ipv4Addr),
    /// Directly attached through an interface (link-level gateway).
    Link(String),
    None,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteFlags {
    pub up: bool,
    pub gateway: bool,
    pub host: bool,
    #[serde(rename = "static")]
    pub static_: bool,
    /// Cloned on demand (ARP and similar entries); never installed by anyone.
    pub cloned: bool,
    /// Bound to one interface (macOS `RTF_IFSCOPE`, `I` in netstat); such
    /// routes only serve traffic already scoped to that interface.
    pub ifscope: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub dest: Ipv4Cidr,
    pub gateway: Gateway,
    pub iface: String,
    #[serde(default)]
    pub flags: RouteFlags,
}

impl Route {
    /// Routes that take part in ordinary destination lookup.
    pub fn is_effective(&self) -> bool {
        !self.flags.cloned && !self.flags.ifscope
    }

    pub fn via_tunnel(&self) -> bool {
        is_tunnel_iface(&self.iface)
    }
}

/// Interfaces created by VPN clients: utun (macOS tun, libipsec, openconnect,
/// openvpn), ppp (pppd: the SonicWall tunnel's, or a script's openfortivpn's),
/// tun/xfrm/ipsec on Linux.
pub fn is_tunnel_iface(name: &str) -> bool {
    ["utun", "ppp", "tun", "ipsec", "xfrm", "wg"].iter().any(|p| {
        name.strip_prefix(p).is_some_and(|rest| rest.is_empty() || rest.bytes().all(|b| b.is_ascii_digit()))
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSnapshot {
    pub routes: Vec<Route>,
}

impl RouteSnapshot {
    pub fn new(routes: Vec<Route>) -> Self {
        Self { routes }
    }

    pub fn effective(&self) -> impl Iterator<Item = &Route> {
        self.routes.iter().filter(|r| r.is_effective())
    }

    /// Effective routes whose destination is exactly `dest`.
    pub fn exact(&self, dest: &Ipv4Cidr) -> Vec<&Route> {
        self.effective().filter(|r| &r.dest == dest).collect()
    }

    /// The route a packet to `ip` would take (longest prefix match).
    pub fn lookup(&self, ip: Ipv4Addr) -> Option<&Route> {
        self.effective().filter(|r| r.dest.contains_addr(ip)).max_by_key(|r| r.dest.prefix())
    }

    /// The unscoped default route through a physical interface, if any.
    pub fn physical_default(&self) -> Option<&Route> {
        self.effective().find(|r| {
            r.dest.is_default() && !r.via_tunnel() && matches!(r.gateway, Gateway::Addr(_))
        })
    }

    /// Effective routes going through tunnel interfaces.
    pub fn tunnel_routes(&self) -> impl Iterator<Item = &Route> {
        self.effective().filter(|r| r.via_tunnel())
    }
}

#[cfg(test)]
pub(crate) mod test_util {
    use super::*;

    pub fn route(dest: &str, iface: &str) -> Route {
        Route { dest: dest.parse().unwrap(), gateway: Gateway::Link(iface.into()), iface: iface.into(), flags: up() }
    }

    pub fn via(dest: &str, gw: &str, iface: &str) -> Route {
        Route {
            dest: dest.parse().unwrap(),
            gateway: Gateway::Addr(gw.parse().unwrap()),
            iface: iface.into(),
            flags: RouteFlags { gateway: true, ..up() },
        }
    }

    pub fn up() -> RouteFlags {
        RouteFlags { up: true, ..Default::default() }
    }

    /// A table with a home LAN, a catch-all VPN claiming RFC1918 and a
    /// client VPN with specific networks (all addresses are documentation
    /// or private examples).
    pub fn sample() -> RouteSnapshot {
        let mut scoped = via("0.0.0.0/0", "192.168.50.1", "en0");
        scoped.flags.ifscope = true;
        let mut arp = route("192.168.50.20/32", "en0");
        arp.flags.cloned = true;
        RouteSnapshot::new(vec![
            via("0.0.0.0/0", "192.168.50.1", "en0"),
            scoped,
            route("192.168.50.0/24", "en0"),
            arp,
            route("10.0.0.0/8", "utun4"),
            route("172.16.0.0/12", "utun4"),
            route("192.168.0.0/16", "utun4"),
            route("10.99.1.0/24", "utun6"),
            via("192.168.77.5/32", "192.168.50.1", "en0"),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::*;
    use super::*;

    #[test]
    fn tunnel_names() {
        for n in ["utun0", "utun12", "ppp0", "tun3", "xfrm1", "ipsec0", "wg0"] {
            assert!(is_tunnel_iface(n), "{n}");
        }
        for n in ["en0", "bridge100", "lo0", "utunx", "pppoe0", "awdl0"] {
            assert!(!is_tunnel_iface(n), "{n}");
        }
    }

    #[test]
    fn exact_ignores_cloned_and_scoped() {
        let t = sample();
        assert_eq!(t.exact(&"0.0.0.0/0".parse().unwrap()).len(), 1);
        assert!(t.exact(&"192.168.50.20/32".parse().unwrap()).is_empty());
        assert_eq!(t.exact(&"192.168.0.0/16".parse().unwrap())[0].iface, "utun4");
    }

    #[test]
    fn longest_prefix_lookup() {
        let t = sample();
        assert_eq!(t.lookup("10.99.1.7".parse().unwrap()).unwrap().iface, "utun6");
        assert_eq!(t.lookup("10.5.5.5".parse().unwrap()).unwrap().iface, "utun4");
        assert_eq!(t.lookup("192.168.50.9".parse().unwrap()).unwrap().iface, "en0");
        assert_eq!(t.lookup("192.168.77.5".parse().unwrap()).unwrap().iface, "en0");
        assert_eq!(t.lookup("203.0.113.1".parse().unwrap()).unwrap().dest, Ipv4Cidr::DEFAULT);
    }

    #[test]
    fn physical_default() {
        let t = sample();
        let d = t.physical_default().unwrap();
        assert_eq!(d.iface, "en0");
        assert_eq!(d.gateway, Gateway::Addr("192.168.50.1".parse().unwrap()));
        assert!(!d.flags.ifscope);
    }
}
