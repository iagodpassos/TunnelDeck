//! Checks a connection's planned routes against the current table before
//! anything is installed.
//!
//! The rule carried over from the scripts: a client network that is
//! *contained* in a broader route owned by another tunnel is fine, because
//! the more specific route wins by longest-prefix match (that is how every
//! client coexists with a catch-all VPN claiming all of RFC1918). Only an
//! *identical* network already owned by another interface is a conflict:
//! routing cannot tell two equal prefixes apart.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::cidr::Ipv4Cidr;
use crate::routes::RouteSnapshot;

/// The shortest prefix a connection may install. Anything broader than /8
/// would swallow unrelated traffic (and 0/0 would be a full tunnel).
pub const MIN_PREFIX: u8 = 8;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Finding {
    /// The same network is already routed through another interface.
    Conflict { cidr: Ipv4Cidr, owner: String },
    /// Default route or a prefix shorter than [`MIN_PREFIX`].
    TooBroad { cidr: Ipv4Cidr },
    /// More specific than a route through another tunnel: it will win by
    /// longest-prefix match. Informational.
    Shadows { cidr: Ipv4Cidr, broader: Ipv4Cidr, owner: String },
    /// A pin (route forced through the physical gateway) for a network a
    /// tunnel already owns exactly; pinning it would steal that tunnel's route.
    PinOwnedByTunnel { cidr: Ipv4Cidr, owner: String },
    /// A host that must stay local falls inside a planned route; it will be
    /// pinned to the physical gateway.
    LocalHostCaptured { host: Ipv4Addr, by: Ipv4Cidr },
}

impl Finding {
    pub fn is_blocking(&self) -> bool {
        matches!(self, Finding::Conflict { .. } | Finding::TooBroad { .. } | Finding::PinOwnedByTunnel { .. })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn is_blocking(&self) -> bool {
        self.findings.iter().any(Finding::is_blocking)
    }

    pub fn blocking(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| f.is_blocking())
    }
}

pub struct Plan<'a> {
    /// Networks to route through the new tunnel.
    pub routes: &'a [Ipv4Cidr],
    /// Networks to force through the physical gateway (`routes_exclude`).
    pub pins: &'a [Ipv4Cidr],
    /// Hosts that must never go through any tunnel.
    pub always_local: &'a [Ipv4Addr],
    /// The tunnel's own interface, when re-checking a live session; routes
    /// already on it are not conflicts.
    pub own_iface: Option<&'a str>,
}

pub fn check(plan: &Plan<'_>, table: &RouteSnapshot) -> Report {
    let mut findings = Vec::new();
    let is_own = |iface: &str| plan.own_iface == Some(iface);

    for cidr in plan.routes {
        if cidr.prefix() < MIN_PREFIX {
            findings.push(Finding::TooBroad { cidr: *cidr });
            continue;
        }
        let exact: Vec<_> = table.exact(cidr).into_iter().filter(|r| !is_own(&r.iface)).collect();
        if let Some(r) = exact.first() {
            findings.push(Finding::Conflict { cidr: *cidr, owner: r.iface.clone() });
            continue;
        }
        // The broadest tunnel route containing it, to report what it beats.
        if let Some(r) = table
            .tunnel_routes()
            .filter(|r| !is_own(&r.iface) && !r.dest.is_default() && r.dest.contains(cidr))
            .min_by_key(|r| r.dest.prefix())
        {
            findings.push(Finding::Shadows { cidr: *cidr, broader: r.dest, owner: r.iface.clone() });
        }
    }

    for cidr in plan.pins {
        if let Some(r) = table.exact(cidr).into_iter().find(|r| r.via_tunnel() && !is_own(&r.iface)) {
            findings.push(Finding::PinOwnedByTunnel { cidr: *cidr, owner: r.iface.clone() });
        }
    }

    for host in plan.always_local {
        if let Some(by) = plan.routes.iter().filter(|c| c.contains_addr(*host)).max_by_key(|c| c.prefix()) {
            findings.push(Finding::LocalHostCaptured { host: *host, by: *by });
        }
    }

    Report { findings }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::test_util::sample;

    fn cidrs(v: &[&str]) -> Vec<Ipv4Cidr> {
        v.iter().map(|s| s.parse().unwrap()).collect()
    }

    fn run(routes: &[&str], pins: &[&str], local: &[&str], own: Option<&str>) -> Report {
        let routes = cidrs(routes);
        let pins = cidrs(pins);
        let local: Vec<Ipv4Addr> = local.iter().map(|s| s.parse().unwrap()).collect();
        check(&Plan { routes: &routes, pins: &pins, always_local: &local, own_iface: own }, &sample())
    }

    #[test]
    fn contained_in_catch_all_is_fine() {
        let r = run(&["192.168.10.0/24", "192.168.11.0/24"], &[], &[], None);
        assert!(!r.is_blocking());
        assert_eq!(r.findings.len(), 2);
        assert!(matches!(&r.findings[0], Finding::Shadows { broader, owner, .. }
            if broader.to_string() == "192.168.0.0/16" && owner == "utun4"));
    }

    #[test]
    fn identical_network_conflicts() {
        let r = run(&["192.168.0.0/16"], &[], &[], None);
        assert!(r.is_blocking());
        assert_eq!(r.findings, vec![Finding::Conflict { cidr: "192.168.0.0/16".parse().unwrap(), owner: "utun4".into() }]);
        // the home LAN too: the add would fail
        assert!(run(&["192.168.50.0/24"], &[], &[], None).is_blocking());
    }

    #[test]
    fn same_network_address_as_catch_all_is_not_confused() {
        // 192.168.0.0/24 starts where the /16 starts: an exact comparison
        // must not mistake one for the other.
        let r = run(&["192.168.0.0/24"], &[], &[], None);
        assert!(!r.is_blocking());
    }

    #[test]
    fn own_routes_are_not_conflicts() {
        assert!(!run(&["10.99.1.0/24"], &[], &[], Some("utun6")).is_blocking());
        assert!(run(&["10.99.1.0/24"], &[], &[], None).is_blocking());
    }

    #[test]
    fn too_broad() {
        assert!(run(&["0.0.0.0/0"], &[], &[], None).is_blocking());
        assert!(run(&["10.0.0.0/7"], &[], &[], None).is_blocking());
    }

    #[test]
    fn pins() {
        assert!(run(&[], &["10.99.1.0/24"], &[], None).is_blocking());
        assert!(!run(&[], &["192.168.77.5/32"], &[], None).is_blocking());
    }

    #[test]
    fn local_host_inside_planned_route() {
        let r = run(&["192.168.77.0/24"], &[], &["192.168.77.5", "203.0.113.1"], None);
        assert!(!r.is_blocking());
        assert!(r.findings.contains(&Finding::LocalHostCaptured {
            host: "192.168.77.5".parse().unwrap(),
            by: "192.168.77.0/24".parse().unwrap()
        }));
    }
}
