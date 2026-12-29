//! What a connection changes in the system: the steps that put its routes,
//! pins and DNS in place, the ones that put them back after the network
//! changed, and the ones that undo them.
//!
//! Every step is decided here against a picture of the routing table; the
//! service only carries them out. It notes each one in the session's journal
//! before carrying it out ([`Applied::record`]), so that whatever happens in
//! between, it knows what there may be to undo.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::cidr::Ipv4Cidr;
use crate::openvpn::push::Pushed;
use crate::preflight::MIN_PREFIX;
use crate::routes::{Gateway, RouteSnapshot};
use crate::validate::{self, Invalid};

/// Scoped DNS entries are `State:/Network/Service/tunneldeck-<id>/DNS`.
pub const DNS_KEY_PREFIX: &str = "tunneldeck-";

const MAX_ROUTES: usize = 256;
const MAX_PINS: usize = 64;
const MAX_DNS_SERVERS: usize = 8;
const MAX_DOMAINS: usize = 16;

/// What a connection asks of the system, from its credentials and settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Routing {
    /// Through the tunnel. None is discovery: nothing at all is applied.
    pub routes: Vec<Ipv4Cidr>,
    /// Inside `routes`, but kept on the physical gateway.
    #[serde(default)]
    pub exclude: Vec<Ipv4Cidr>,
    /// When empty, the ones the server announces are used.
    #[serde(default)]
    pub dns_servers: Vec<Ipv4Addr>,
    /// The domains the tunnel's DNS answers for; the rest of the DNS stays
    /// on the physical network.
    #[serde(default)]
    pub dns_domains: Vec<String>,
    /// The domains only send their own names to the tunnel's DNS: they are
    /// not searched, so a short name never goes there.
    #[serde(default)]
    pub dns_match_only: bool,
    /// Hosts that never go through a tunnel (the settings').
    #[serde(default)]
    pub always_local: Vec<Ipv4Addr>,
    /// The networks are the ones the server offers, and so is the DNS the
    /// profile does not give. `routes` stays empty.
    #[serde(default)]
    pub follow: bool,
    /// Everything goes through the tunnel but the local network, the hosts
    /// kept local and what other tunnels have: asked for by the profile, or
    /// by the server when it is followed.
    #[serde(default)]
    pub all_traffic: bool,
}

impl Routing {
    pub fn is_discovery(&self) -> bool {
        self.routes.is_empty() && !self.follow && !self.all_traffic
    }

    /// What to apply once the server's offer is known: this, or what the
    /// server offered when it is followed. An offer is the word of a server
    /// the user chose, and still not trusted: the limits of a profile hold
    /// for it, and what is left out is told.
    pub fn settled(&self, offer: Option<&Pushed>) -> (Routing, Vec<Warning>) {
        if !self.follow {
            return (self.clone(), Vec::new());
        }
        let mut out = Routing { follow: false, ..self.clone() };
        let mut warnings = Vec::new();
        let Some(offer) = offer else {
            return (out, vec![Warning::NothingOffered]);
        };
        let mut left_out = 0;
        for dest in &offer.routes {
            if dest.prefix() < MIN_PREFIX {
                warnings.push(Warning::TooBroad { dest: *dest });
            } else if out.routes.len() == MAX_ROUTES {
                left_out += 1;
            } else if !out.routes.contains(dest) {
                out.routes.push(*dest);
            }
        }
        if left_out > 0 {
            warnings.push(Warning::TooMany { left_out });
        }
        out.all_traffic |= offer.redirect_gateway;
        if out.routes.is_empty() && !out.all_traffic {
            warnings.push(Warning::NothingOffered);
        }
        if out.dns_servers.is_empty() {
            out.dns_servers = offer.dns.iter().copied().take(MAX_DNS_SERVERS).collect();
        }
        if out.dns_domains.is_empty() {
            let valid = offer.domains.iter().filter(|d| validate::domain(d).is_ok());
            out.dns_domains = valid.take(MAX_DOMAINS).cloned().collect();
        }
        // servers for no domain in particular would have to answer for every
        // name, and the DNS of the physical network is only taken over with
        // all the traffic
        if out.dns_domains.is_empty() && !out.dns_servers.is_empty() && !out.all_traffic {
            out.dns_servers.clear();
            if !out.routes.is_empty() {
                warnings.push(Warning::DnsForNoDomain);
            }
        }
        (out, warnings)
    }

    /// The service checks again everything the client checked.
    pub fn validate(&self) -> Result<(), Invalid> {
        let too_many = |what, max| Err(Invalid { what, reason: format!("more than {max}") });
        if self.routes.len() > MAX_ROUTES {
            return too_many("routes", MAX_ROUTES);
        }
        if self.exclude.len() + self.always_local.len() > MAX_PINS {
            return too_many("local hosts", MAX_PINS);
        }
        if self.dns_servers.len() > MAX_DNS_SERVERS {
            return too_many("DNS servers", MAX_DNS_SERVERS);
        }
        if self.dns_domains.len() > MAX_DOMAINS {
            return too_many("DNS domains", MAX_DOMAINS);
        }
        if self.follow && !self.routes.is_empty() {
            return Err(Invalid { what: "routes", reason: "given, when the server's are to be followed".into() });
        }
        for cidr in self.routes.iter().chain(&self.exclude) {
            if cidr.prefix() < MIN_PREFIX {
                return Err(Invalid { what: "route", reason: format!("{cidr} is broader than /{MIN_PREFIX}") });
            }
        }
        if let Some(both) = self.exclude.iter().find(|c| self.routes.contains(c)) {
            return Err(Invalid { what: "excluded route", reason: format!("{both} is also a route") });
        }
        for domain in &self.dns_domains {
            validate::domain(domain)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSetting {
    /// The configd entry, `tunneldeck-<id>`.
    pub key: String,
    pub servers: Vec<Ipv4Addr>,
    pub domains: Vec<String>,
    /// Not searched as well.
    #[serde(default)]
    pub match_only: bool,
    /// For every name, not only those of `domains`: with all the traffic.
    #[serde(default)]
    pub all: bool,
    /// The tunnel, to tell a live entry from one left behind.
    pub iface: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Action {
    AddRoute { dest: Ipv4Cidr, iface: String },
    DeleteRoute { dest: Ipv4Cidr, iface: String },
    /// A route through the physical gateway, more specific than the tunnel's.
    AddPin { dest: Ipv4Cidr, gateway: Ipv4Addr },
    DeletePin { dest: Ipv4Cidr, gateway: Ipv4Addr },
    SetDns(DnsSetting),
    RemoveDns { key: String },
    FlushDnsCache,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub dest: Ipv4Cidr,
    pub gateway: Ipv4Addr,
}

/// What a session has changed, as its journal keeps it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Applied {
    pub iface: Option<String>,
    #[serde(default)]
    pub routes: Vec<Ipv4Cidr>,
    #[serde(default)]
    pub pins: Vec<Pin>,
    #[serde(default)]
    pub dns: Option<DnsSetting>,
}

impl Applied {
    /// Notes a change before it is made.
    pub fn record(&mut self, action: &Action) {
        match action {
            Action::AddRoute { dest, iface } => {
                self.iface = Some(iface.clone());
                if !self.routes.contains(dest) {
                    self.routes.push(*dest);
                }
            }
            Action::AddPin { dest, gateway } => {
                let pin = Pin { dest: *dest, gateway: *gateway };
                if !self.pins.contains(&pin) {
                    self.pins.push(pin);
                }
            }
            Action::SetDns(dns) => self.dns = Some(dns.clone()),
            _ => {}
        }
    }

    /// Notes that a change is gone: undone, or never made.
    pub fn forget(&mut self, action: &Action) {
        match action {
            Action::AddRoute { dest, .. } | Action::DeleteRoute { dest, .. } => self.routes.retain(|r| r != dest),
            Action::AddPin { dest, gateway } | Action::DeletePin { dest, gateway } => {
                self.pins.retain(|p| !(p.dest == *dest && p.gateway == *gateway))
            }
            Action::SetDns(_) | Action::RemoveDns { .. } => self.dns = None,
            Action::FlushDnsCache => {}
        }
    }

    pub fn is_empty(&self) -> bool {
        self.routes.is_empty() && self.pins.is_empty() && self.dns.is_none()
    }
}

/// Something asked for that could not be put in place. The rest still is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Warning {
    /// Another interface already has this exact network.
    Taken { dest: Ipv4Cidr, owner: String },
    /// No physical default route to keep a local host on.
    NoGateway { dest: Ipv4Cidr },
    /// DNS domains without any server to ask.
    NoDnsServers,
    /// The system refused a step.
    NotApplied { action: Action, reason: String },
    /// Followed, the server offered no network.
    NothingOffered,
    /// Followed, the server offered a network broader than a profile may have.
    TooBroad { dest: Ipv4Cidr },
    /// Followed, the server offered more networks than a profile may have.
    TooMany { left_out: usize },
    /// All the traffic was to go through the tunnel, and where the server
    /// is could not be told: its own packets would go in as well.
    NoServerAddress,
    /// Followed, the server offered DNS servers and no domain for them.
    DnsForNoDomain,
}

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Action::AddRoute { dest, iface } => write!(f, "route {dest} through {iface}"),
            Action::DeleteRoute { dest, iface } => write!(f, "removing the route {dest} through {iface}"),
            Action::AddPin { dest, gateway } => write!(f, "keeping {dest} local through {gateway}"),
            Action::DeletePin { dest, gateway } => write!(f, "removing the local route {dest} through {gateway}"),
            Action::SetDns(dns) if dns.all => f.write_str("DNS for every name"),
            Action::SetDns(dns) => write!(f, "DNS for {}", dns.domains.join(", ")),
            Action::RemoveDns { .. } => f.write_str("removing the DNS entry"),
            Action::FlushDnsCache => f.write_str("flushing the DNS cache"),
        }
    }
}

impl Warning {
    /// For people. `connection` gives the name of the connection behind an
    /// interface, when there is one: "utun6" alone says little to someone
    /// with two clients on the same network.
    pub fn told(&self, connection: impl Fn(&str) -> Option<String>) -> String {
        match self {
            Warning::Taken { dest, owner } => match connection(owner) {
                Some(name) => format!("{dest} already goes through {name} ({owner}), and stays there"),
                None => self.to_string(),
            },
            _ => self.to_string(),
        }
    }
}

impl std::fmt::Display for Warning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Warning::Taken { dest, owner } => write!(f, "{dest} already goes through {owner}, and stays there"),
            Warning::NoGateway { dest } => write!(f, "{dest} could not be kept local: no gateway"),
            Warning::NoDnsServers => f.write_str("no DNS server for the tunnel's domains: their names will not resolve"),
            Warning::NotApplied { action, reason } => write!(f, "{action}: {reason}"),
            Warning::NothingOffered => f.write_str("the server offered no network: nothing goes through the tunnel"),
            Warning::TooBroad { dest } => write!(f, "{dest}, which the server offered, is too broad and was left out"),
            Warning::TooMany { left_out } => {
                write!(f, "the server offered more than {MAX_ROUTES} networks: {left_out} were left out")
            }
            Warning::NoServerAddress => {
                f.write_str("the server's address is not known, so not all the traffic goes through the tunnel")
            }
            Warning::DnsForNoDomain => {
                f.write_str("the server offered DNS servers for no domain in particular: they are not used")
            }
        }
    }
}

pub fn dns_key(id: &str) -> String {
    format!("{DNS_KEY_PREFIX}{id}")
}

/// 0.0.0.0/1 and 128.0.0.0/1.
pub fn halves() -> [Ipv4Cidr; 2] {
    [Ipv4Addr::new(0, 0, 0, 0), Ipv4Addr::new(128, 0, 0, 0)]
        .map(|a| Ipv4Cidr::new(a, 1).expect("a network of its prefix"))
}

fn physical_gateway(table: &RouteSnapshot) -> Option<Ipv4Addr> {
    match table.physical_default()?.gateway {
        Gateway::Addr(gw) => Some(gw),
        _ => None,
    }
}

/// The steps that apply a connection's routing once its tunnel is up on
/// `iface`. `dns_servers` are the profile's, or else the server's.
///
/// `servers` is where the tunnel itself goes to, when that is known: with
/// all the traffic they are kept out of it.
pub fn connect(
    id: &str,
    routing: &Routing,
    dns_servers: &[Ipv4Addr],
    servers: &[Ipv4Addr],
    iface: &str,
    table: &RouteSnapshot,
) -> (Vec<Action>, Vec<Warning>) {
    let (mut actions, mut warnings) = (Vec::new(), Vec::new());
    if routing.is_discovery() {
        return (actions, warnings);
    }
    // All the traffic is the two halves of the address space: more specific
    // than the default route, which stays as it is and comes back by itself,
    // and less than anything else, so the local network and the networks of
    // other tunnels stay where they are.
    let mut all = routing.all_traffic;
    if all {
        let theirs = halves().into_iter().find_map(|half| {
            table.exact(&half).into_iter().find(|r| r.iface != iface).map(|r| (half, r.iface.clone()))
        });
        if let Some((dest, owner)) = theirs {
            // one tunnel has everything at a time
            warnings.push(Warning::Taken { dest, owner });
            all = false;
        } else if servers.is_empty() {
            warnings.push(Warning::NoServerAddress);
            all = false;
        }
    }
    if all {
        // first of all: what carries the tunnel must not go into it. Only
        // a server reached by the default route needs it; a network of its
        // own (the local one, another tunnel's) wins over the halves anyway.
        let mut pins = Vec::new();
        for server in servers {
            if table.lookup(*server).is_some_and(|r| !r.dest.is_default()) {
                continue;
            }
            let dest = Ipv4Cidr::host(*server);
            match physical_gateway(table) {
                Some(gateway) => pins.push(Action::AddPin { dest, gateway }),
                None => {
                    warnings.push(Warning::NoGateway { dest });
                    all = false;
                }
            }
        }
        if all {
            actions.extend(pins);
        }
    }
    let mut tunneled: Vec<Ipv4Cidr> = Vec::new();
    let mut add = |dest: Ipv4Cidr, actions: &mut Vec<Action>, warnings: &mut Vec<Warning>| {
        if tunneled.contains(&dest) {
            return;
        }
        tunneled.push(dest);
        let exact = table.exact(&dest);
        if exact.iter().any(|r| r.iface == iface) {
            return;
        }
        match exact.first() {
            Some(other) => warnings.push(Warning::Taken { dest, owner: other.iface.clone() }),
            None => actions.push(Action::AddRoute { dest, iface: iface.into() }),
        }
    };
    for dest in &routing.routes {
        add(*dest, &mut actions, &mut warnings);
    }
    if all {
        for half in halves() {
            add(half, &mut actions, &mut warnings);
        }
    }
    // with all the traffic the tunnel's DNS answers for every name, when the
    // tunnel has one: the network's own may not be reachable from the far end
    let named = !routing.dns_domains.is_empty() || (all && !dns_servers.is_empty());
    // Each server gets a route of its own, or a broader VPN's catch-all
    // (all of RFC1918, say) would take its queries. Only the ones that will
    // be asked: a gateway may offer a public server, which is nobody's to
    // send through the tunnel when no name goes to it.
    for server in dns_servers.iter().filter(|_| named) {
        if !routing.routes.iter().any(|r| r.contains_addr(*server)) {
            add(Ipv4Cidr::host(*server), &mut actions, &mut warnings);
        }
    }

    let local_hosts = routing
        .always_local
        .iter()
        .filter(|host| all || routing.routes.iter().any(|r| r.contains_addr(**host)))
        .map(|host| Ipv4Cidr::host(*host));
    let gateway = physical_gateway(table);
    for dest in routing.exclude.iter().copied().chain(local_hosts) {
        let exact = table.exact(&dest);
        if exact.iter().any(|r| !r.via_tunnel()) {
            continue;
        }
        match (exact.first(), gateway) {
            (Some(other), _) => warnings.push(Warning::Taken { dest, owner: other.iface.clone() }),
            (None, Some(gateway)) => {
                let pin = Action::AddPin { dest, gateway };
                if !actions.contains(&pin) {
                    actions.push(pin);
                }
            }
            (None, None) => warnings.push(Warning::NoGateway { dest }),
        }
    }

    if named {
        if dns_servers.is_empty() {
            warnings.push(Warning::NoDnsServers);
        } else {
            actions.push(Action::SetDns(DnsSetting {
                key: dns_key(id),
                servers: dns_servers.to_vec(),
                domains: routing.dns_domains.clone(),
                match_only: routing.dns_match_only,
                all,
                iface: iface.into(),
            }));
            actions.push(Action::FlushDnsCache);
        }
    }
    (actions, warnings)
}

/// The steps that put back what the network took away: routes gone from the
/// tunnel, pins lost or left on a gateway that is no longer the one.
///
/// Deleting a route that is already gone counts as done, so a pin that went
/// away with the old network is deleted (and forgotten) like any other.
pub fn reconcile(applied: &Applied, table: &RouteSnapshot) -> Vec<Action> {
    let mut actions = Vec::new();
    let Some(iface) = &applied.iface else { return actions };
    for dest in &applied.routes {
        let exact = table.exact(dest);
        if exact.is_empty() {
            actions.push(Action::AddRoute { dest: *dest, iface: iface.clone() });
        }
    }
    let Some(now) = physical_gateway(table) else { return actions };
    for pin in &applied.pins {
        let present = table
            .exact(&pin.dest)
            .iter()
            .any(|r| !r.via_tunnel() && r.gateway == Gateway::Addr(pin.gateway));
        if present && pin.gateway == now {
            continue;
        }
        if present || pin.gateway != now {
            actions.push(Action::DeletePin { dest: pin.dest, gateway: pin.gateway });
        }
        if table.exact(&pin.dest).iter().all(|r| !r.via_tunnel()) {
            actions.push(Action::AddPin { dest: pin.dest, gateway: now });
        }
    }
    actions
}

/// The steps that undo everything a session applied, touching only what is
/// still its own: a route is deleted only from the session's interface, a
/// pin only through the gateway it was made with.
/// Forgets the changes the table no longer has: a tunnel that dies takes
/// its interface's routes with it, and someone else may have removed or
/// taken one. Nothing of them is left to undo.
pub fn forget_gone(applied: &mut Applied, table: &RouteSnapshot) {
    let iface = applied.iface.clone();
    applied.routes.retain(|dest| iface.as_ref().is_some_and(|i| table.exact(dest).iter().any(|r| &r.iface == i)));
    applied
        .pins
        .retain(|pin| table.exact(&pin.dest).iter().any(|r| !r.via_tunnel() && r.gateway == Gateway::Addr(pin.gateway)));
}

pub fn teardown(applied: &Applied, table: &RouteSnapshot) -> Vec<Action> {
    let mut actions = Vec::new();
    if let Some(dns) = &applied.dns {
        actions.push(Action::RemoveDns { key: dns.key.clone() });
    }
    if let Some(iface) = &applied.iface {
        for dest in &applied.routes {
            if table.exact(dest).iter().any(|r| &r.iface == iface) {
                actions.push(Action::DeleteRoute { dest: *dest, iface: iface.clone() });
            }
        }
    }
    for pin in &applied.pins {
        if table.exact(&pin.dest).iter().any(|r| !r.via_tunnel() && r.gateway == Gateway::Addr(pin.gateway)) {
            actions.push(Action::DeletePin { dest: pin.dest, gateway: pin.gateway });
        }
    }
    if applied.dns.is_some() {
        actions.push(Action::FlushDnsCache);
    }
    actions
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::test_util::{route, sample, via};

    fn cidr(s: &str) -> Ipv4Cidr {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn routing() -> Routing {
        Routing {
            routes: vec![cidr("192.168.0.0/24"), cidr("10.20.0.0/16")],
            exclude: vec![cidr("10.20.5.5/32")],
            dns_servers: vec![],
            dns_domains: vec!["corp.example".into()],
            dns_match_only: false,
            always_local: vec![ip("192.168.0.9"), ip("203.0.113.7")],
            follow: false,
            all_traffic: false,
        }
    }

    /// Carries the steps out on a table, the way the system would.
    fn run(table: &mut RouteSnapshot, applied: &mut Applied, actions: &[Action]) {
        for a in actions {
            applied.record(a);
            match a {
                Action::AddRoute { dest, iface } => table.routes.push(route(&dest.to_string(), iface)),
                Action::DeleteRoute { dest, iface } => table.routes.retain(|r| !(r.dest == *dest && &r.iface == iface)),
                Action::AddPin { dest, gateway } => {
                    table.routes.push(via(&dest.to_string(), &gateway.to_string(), "en0"))
                }
                Action::DeletePin { dest, gateway } => {
                    table.routes.retain(|r| !(r.dest == *dest && r.gateway == Gateway::Addr(*gateway)))
                }
                _ => {}
            }
            if matches!(a, Action::DeleteRoute { .. } | Action::DeletePin { .. } | Action::RemoveDns { .. }) {
                applied.forget(a);
            }
        }
    }

    #[test]
    fn applies_routes_pins_and_dns() {
        let table = sample();
        let dns = [ip("10.20.0.10"), ip("172.31.0.2")];
        let (actions, warnings) = connect("acme", &routing(), &dns, &[], "utun9", &table);
        assert_eq!(warnings, []);
        let gw = ip("192.168.50.1");
        assert_eq!(
            actions,
            [
                // under the catch-all's 192.168.0.0/16: the exact comparison
                // does not take one for the other
                Action::AddRoute { dest: cidr("192.168.0.0/24"), iface: "utun9".into() },
                Action::AddRoute { dest: cidr("10.20.0.0/16"), iface: "utun9".into() },
                // 10.20.0.10 is inside a route already; 172.31.0.2 is not
                Action::AddRoute { dest: cidr("172.31.0.2/32"), iface: "utun9".into() },
                Action::AddPin { dest: cidr("10.20.5.5/32"), gateway: gw },
                Action::AddPin { dest: cidr("192.168.0.9/32"), gateway: gw },
                Action::SetDns(DnsSetting {
                    key: "tunneldeck-acme".into(),
                    servers: vec![ip("10.20.0.10"), ip("172.31.0.2")],
                    domains: vec!["corp.example".into()],
                    match_only: false,
                    all: false,
                    iface: "utun9".into(),
                }),
                Action::FlushDnsCache,
            ]
        );
        let only = Routing { dns_match_only: true, ..routing() };
        let (actions, _) = connect("acme", &only, &[ip("10.20.0.10")], &[], "utun9", &table);
        assert!(actions.iter().any(|a| matches!(a, Action::SetDns(d) if d.match_only)));
    }

    #[test]
    fn never_takes_another_interfaces_network() {
        let r = Routing { routes: vec![cidr("10.99.1.0/24"), cidr("192.168.77.5/32")], ..Default::default() };
        let (actions, warnings) = connect("acme", &r, &[], &[], "utun9", &sample());
        assert_eq!(actions, []);
        assert_eq!(
            warnings,
            [
                Warning::Taken { dest: cidr("10.99.1.0/24"), owner: "utun6".into() },
                Warning::Taken { dest: cidr("192.168.77.5/32"), owner: "en0".into() },
            ]
        );
    }

    #[test]
    fn discovery_changes_nothing() {
        let r = Routing { dns_domains: vec!["corp.example".into()], ..Default::default() };
        assert_eq!(connect("acme", &r, &[ip("10.0.0.1")], &[], "utun9", &sample()), (vec![], vec![]));
    }

    #[test]
    fn follows_what_the_server_offers() {
        let follow = Routing { follow: true, always_local: vec![ip("10.20.0.9")], ..Default::default() };
        assert!(!follow.is_discovery());
        let offer = Pushed {
            routes: vec![cidr("10.20.0.0/16"), cidr("10.20.0.0/16"), cidr("172.20.0.0/16")],
            dns: vec![ip("10.20.0.10")],
            domains: vec!["corp.example".into(), "bad..name".into()],
            redirect_gateway: false,
        };
        let (settled, warnings) = follow.settled(Some(&offer));
        assert_eq!(warnings, []);
        assert_eq!(settled.routes, [cidr("10.20.0.0/16"), cidr("172.20.0.0/16")]);
        assert_eq!(settled.dns_servers, [ip("10.20.0.10")]);
        assert_eq!(settled.dns_domains, ["corp.example"]);
        assert!(!settled.follow && settled.validate().is_ok());
        // and from there on it is a profile like any other
        let table = sample();
        let (actions, _) = connect("acme", &settled, &settled.dns_servers, &[], "utun9", &table);
        assert!(actions.contains(&Action::AddRoute { dest: cidr("172.20.0.0/16"), iface: "utun9".into() }));
        assert!(actions.contains(&Action::AddPin { dest: cidr("10.20.0.9/32"), gateway: ip("192.168.50.1") }));
        assert!(actions.iter().any(|a| matches!(a, Action::SetDns(d) if d.domains == ["corp.example"])));

        // the profile's DNS wins over the offered one
        let own =
            Routing { dns_servers: vec![ip("10.9.9.9")], dns_domains: vec!["own.example".into()], ..follow.clone() };
        let (settled, _) = own.settled(Some(&offer));
        assert_eq!(settled.dns_servers, [ip("10.9.9.9")]);
        assert_eq!(settled.dns_domains, ["own.example"]);

        // a profile that does not follow is what it was
        let fixed = routing();
        assert_eq!(fixed.settled(Some(&offer)), (fixed.clone(), vec![]));
    }

    #[test]
    fn an_offer_is_held_to_a_profiles_limits() {
        let follow = Routing { follow: true, ..Default::default() };
        assert_eq!(follow.settled(None).1, [Warning::NothingOffered]);
        assert_eq!(follow.settled(Some(&Pushed::default())).1, [Warning::NothingOffered]);

        let net = |n: usize| cidr(&format!("10.{}.{}.0/24", n / 256, n % 256));
        let mut many: Vec<Ipv4Cidr> = (0..MAX_ROUTES + 3).map(net).collect();
        many.insert(0, cidr("8.0.0.0/5"));
        let offer = Pushed { routes: many, dns: vec![ip("10.0.0.53")], domains: vec![], redirect_gateway: true };
        let (settled, warnings) = follow.settled(Some(&offer));
        assert_eq!(settled.routes.len(), MAX_ROUTES);
        assert_eq!(
            warnings,
            [
                Warning::TooBroad { dest: cidr("8.0.0.0/5") },
                Warning::TooMany { left_out: 3 },
            ]
        );
        // all the traffic was asked for: the DNS goes with it
        assert!(settled.all_traffic);
        assert_eq!(settled.dns_servers, [ip("10.0.0.53")]);
        let split = Pushed { redirect_gateway: false, ..offer };
        assert_eq!(follow.settled(Some(&split)).1.last(), Some(&Warning::DnsForNoDomain));
        assert!(settled.validate().is_ok());

        let both = Routing { routes: vec![cidr("10.0.0.0/24")], follow: true, ..Default::default() };
        assert!(both.validate().is_err());
    }

    #[test]
    fn all_the_traffic_is_two_halves_and_the_server_kept_out() {
        let table = sample();
        let all = Routing { all_traffic: true, always_local: vec![ip("203.0.113.7")], ..Default::default() };
        assert!(!all.is_discovery());
        // 198.51.100.7 goes by the default route; 192.168.50.9 is on the
        // local network and 10.1.2.3 behind another tunnel: no pin for those
        let servers = [ip("198.51.100.7"), ip("192.168.50.9"), ip("10.1.2.3")];
        let (actions, warnings) = connect("acme", &all, &[ip("10.8.0.1")], &servers, "utun9", &table);
        assert_eq!(warnings, []);
        let gw = ip("192.168.50.1");
        assert_eq!(
            actions,
            [
                // before anything goes into the tunnel
                Action::AddPin { dest: cidr("198.51.100.7/32"), gateway: gw },
                Action::AddRoute { dest: cidr("0.0.0.0/1"), iface: "utun9".into() },
                Action::AddRoute { dest: cidr("128.0.0.0/1"), iface: "utun9".into() },
                // or another tunnel's 10.0.0.0/8 would take the queries
                Action::AddRoute { dest: cidr("10.8.0.1/32"), iface: "utun9".into() },
                Action::AddPin { dest: cidr("203.0.113.7/32"), gateway: gw },
                Action::SetDns(DnsSetting {
                    key: "tunneldeck-acme".into(),
                    servers: vec![ip("10.8.0.1")],
                    domains: vec![],
                    match_only: false,
                    all: true,
                    iface: "utun9".into(),
                }),
                Action::FlushDnsCache,
            ]
        );
        // undone like anything else, and the default route was never touched
        let (mut live, mut applied) = (sample(), Applied::default());
        run(&mut live, &mut applied, &actions);
        assert_eq!(live.lookup(ip("8.8.8.8")).unwrap().iface, "utun9");
        assert_eq!(live.lookup(ip("198.51.100.7")).unwrap().iface, "en0");
        assert_eq!(live.lookup(ip("10.99.1.5")).unwrap().iface, "utun6");
        let undo = teardown(&applied, &live);
        run(&mut live, &mut applied, &undo);
        assert_eq!(live, sample());

        // no DNS of the tunnel's: the network's own stays
        let (actions, _) = connect("acme", &all, &[], &servers, "utun9", &table);
        assert!(!actions.iter().any(|a| matches!(a, Action::SetDns(_))));
    }

    #[test]
    fn a_dns_server_for_no_name_gets_no_route() {
        // a gateway that offers a public server and no domain
        let routing = Routing { routes: vec![cidr("10.50.0.0/16")], ..Default::default() };
        let (actions, warnings) = connect("acme", &routing, &[ip("8.8.8.8")], &[], "utun9", &sample());
        assert_eq!(warnings, []);
        assert_eq!(actions, [Action::AddRoute { dest: cidr("10.50.0.0/16"), iface: "utun9".into() }]);
    }

    #[test]
    fn all_the_traffic_needs_the_server_and_only_one_has_it() {
        let all = Routing { all_traffic: true, routes: vec![cidr("10.50.0.0/16")], ..Default::default() };
        // without the server's address only the networks go, and no DNS
        // server that nothing would then ask
        let (actions, warnings) = connect("acme", &all, &[ip("10.8.0.1")], &[], "utun9", &sample());
        assert_eq!(warnings, [Warning::NoServerAddress]);
        assert_eq!(actions, [Action::AddRoute { dest: cidr("10.50.0.0/16"), iface: "utun9".into() }]);
        // another tunnel has everything already
        let mut table = sample();
        table.routes.push(route("0.0.0.0/1", "utun7"));
        let (actions, warnings) = connect("acme", &all, &[], &[ip("198.51.100.7")], "utun9", &table);
        assert_eq!(warnings, [Warning::Taken { dest: cidr("0.0.0.0/1"), owner: "utun7".into() }]);
        assert_eq!(actions, [Action::AddRoute { dest: cidr("10.50.0.0/16"), iface: "utun9".into() }]);
        // no gateway to keep the server on
        let mut table = sample();
        table.routes.retain(|r| !r.dest.is_default());
        let (actions, warnings) = connect("acme", &all, &[], &[ip("198.51.100.7")], "utun9", &table);
        assert_eq!(warnings, [Warning::NoGateway { dest: cidr("198.51.100.7/32") }]);
        assert_eq!(actions.len(), 1);
    }

    #[test]
    fn warns_when_it_cannot_do_everything() {
        let mut table = sample();
        table.routes.retain(|r| !r.dest.is_default());
        let (_, warnings) = connect("acme", &routing(), &[], &[], "utun9", &table);
        assert_eq!(
            warnings,
            [
                Warning::NoGateway { dest: cidr("10.20.5.5/32") },
                Warning::NoGateway { dest: cidr("192.168.0.9/32") },
                Warning::NoDnsServers,
            ]
        );
    }

    #[test]
    fn undoes_only_its_own() {
        let mut table = sample();
        let mut applied = Applied::default();
        let (actions, _) = connect("acme", &routing(), &[ip("172.31.0.2")], &[], "utun9", &table);
        run(&mut table, &mut applied, &actions);
        let before = sample();
        // someone else took one of the networks meanwhile
        table.routes.retain(|r| r.dest != cidr("10.20.0.0/16"));
        table.routes.push(route("10.20.0.0/16", "utun7"));

        let undo = teardown(&applied, &table);
        assert_eq!(undo.first(), Some(&Action::RemoveDns { key: "tunneldeck-acme".into() }));
        assert!(!undo.contains(&Action::DeleteRoute { dest: cidr("10.20.0.0/16"), iface: "utun9".into() }));
        run(&mut table, &mut applied, &undo);
        table.routes.retain(|r| r.iface != "utun7");
        assert_eq!(table, before);
        assert_eq!(applied.pins, []);
        assert_eq!(applied.dns, None);
        // the other route is not ours to undo
        assert_eq!(applied.routes, [cidr("10.20.0.0/16")]);
        forget_gone(&mut applied, &table);
        assert!(applied.is_empty());
    }

    #[test]
    fn forgets_what_went_with_the_tunnel() {
        let mut table = sample();
        let mut applied = Applied::default();
        let (actions, _) = connect("acme", &routing(), &[ip("172.31.0.2")], &[], "utun9", &table);
        run(&mut table, &mut applied, &actions);
        assert!(!applied.routes.is_empty() && !applied.pins.is_empty());
        // the interface is gone, its routes with it
        table.routes.retain(|r| r.iface != "utun9");
        forget_gone(&mut applied, &table);
        assert_eq!(applied.routes, []);
        // what is not the tunnel's stays to be undone
        assert!(!applied.pins.is_empty() && applied.dns.is_some());
        let undo = teardown(&applied, &table);
        run(&mut table, &mut applied, &undo);
        assert!(applied.is_empty());
        assert_eq!(table, sample());
    }

    #[test]
    fn puts_back_what_the_network_took() {
        let mut table = sample();
        let mut applied = Applied::default();
        let (actions, _) = connect("acme", &routing(), &[], &[], "utun9", &table);
        run(&mut table, &mut applied, &actions);
        assert_eq!(reconcile(&applied, &table), []);

        // a new network: another gateway, the pins and a route gone
        table.routes.retain(|r| r.iface != "en0" && r.dest != cidr("10.20.0.0/16"));
        table.routes.push(via("0.0.0.0/0", "10.1.1.1", "en0"));
        let steps = reconcile(&applied, &table);
        let gw = ip("10.1.1.1");
        assert_eq!(
            steps,
            [
                Action::AddRoute { dest: cidr("10.20.0.0/16"), iface: "utun9".into() },
                Action::DeletePin { dest: cidr("10.20.5.5/32"), gateway: ip("192.168.50.1") },
                Action::AddPin { dest: cidr("10.20.5.5/32"), gateway: gw },
                Action::DeletePin { dest: cidr("192.168.0.9/32"), gateway: ip("192.168.50.1") },
                Action::AddPin { dest: cidr("192.168.0.9/32"), gateway: gw },
            ]
        );
        // deleting what went with the old network is a no-op, then forgotten
        run(&mut table, &mut applied, &steps);
        assert_eq!(reconcile(&applied, &table), []);
        assert!(applied.pins.iter().all(|p| p.gateway == gw));
    }

    #[test]
    fn validates() {
        assert!(routing().validate().is_ok());
        let bad = [
            Routing { routes: vec![cidr("10.0.0.0/7")], ..Default::default() },
            Routing { routes: vec![cidr("10.0.0.0/8")], exclude: vec![cidr("10.0.0.0/8")], ..Default::default() },
            Routing { dns_domains: vec!["bad..name".into()], ..Default::default() },
            Routing { routes: vec![cidr("10.0.0.0/24"); MAX_ROUTES + 1], ..Default::default() },
        ];
        for r in bad {
            assert!(r.validate().is_err(), "{r:?}");
        }
    }

    #[test]
    fn the_journal_round_trips() {
        let mut applied = Applied::default();
        let (actions, _) = connect("acme", &routing(), &[ip("10.20.0.10")], &[], "utun9", &sample());
        for a in &actions {
            applied.record(a);
        }
        let json = serde_json::to_string(&applied).unwrap();
        assert_eq!(serde_json::from_str::<Applied>(&json).unwrap(), applied);
        assert!(json.contains(r#""iface":"utun9""#));
    }
}
