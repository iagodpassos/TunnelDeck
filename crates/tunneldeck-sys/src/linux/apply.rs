//! Reading and changing the routing table, and a tunnel's interface.

use std::io;
use std::net::Ipv4Addr;

use tunneldeck_core::apply::Action;
use tunneldeck_core::cidr::Ipv4Cidr;
use tunneldeck_core::ipsec::kernel::Kernel;
use tunneldeck_core::routes::RouteSnapshot;

use super::netlink::{Socket, index_names, index_of};
use super::resolved;
use super::rtnl::{self, Via};
use crate::net::iface_name;
use crate::{Error, Result};

pub fn route_table() -> Result<RouteSnapshot> {
    let bodies = Socket::open()?.dump(rtnl::dump_routes, rtnl::RTM_NEWROUTE)?;
    let names = index_names();
    let bodies: Vec<&[u8]> = bodies.iter().map(Vec::as_slice).collect();
    Ok(RouteSnapshot::new(rtnl::routes(&bodies, |i| names.get(&i).cloned())))
}

pub fn execute(action: &Action) -> Result<()> {
    match action {
        Action::AddRoute { dest, iface } => add(*dest, Via::Link(existing(iface)?)),
        Action::DeleteRoute { dest, iface } => match index_of(iface_name(iface)?) {
            Some(index) => delete(*dest, Via::Link(index)),
            // its routes went with it
            None => Ok(()),
        },
        Action::AddPin { dest, gateway } => add(*dest, Via::Gateway(*gateway)),
        Action::DeletePin { dest, gateway } => delete(*dest, Via::Gateway(*gateway)),
        Action::SetDns(dns) => resolved::set(dns),
        Action::RemoveDns { key } => resolved::remove(key),
        Action::FlushDnsCache => resolved::flush(),
    }
}

fn add(dest: Ipv4Cidr, via: Via) -> Result<()> {
    let answer = Socket::open()?.ask(|seq| rtnl::add_route(seq, dest, via))?;
    answer.map_err(|source| Error::Io { what: "adding a route", source })
}

/// A route that is not there is as good as deleted.
fn delete(dest: Ipv4Cidr, via: Via) -> Result<()> {
    match Socket::open()?.ask(|seq| rtnl::delete_route(seq, dest, via))? {
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Ok(()),
        answer => answer.map_err(|source| Error::Io { what: "deleting a route", source }),
    }
}

fn existing(iface: &str) -> Result<u32> {
    index_of(iface_name(iface)?)
        .ok_or_else(|| Error::Other { what: "interface", reason: format!("{iface} does not exist") })
}

/// As openconnect's vpnc-script does on Linux: up with the MTU, then the
/// address alone (a /32 whose peer is itself).
pub fn set_address(iface: &str, addr: Ipv4Addr, mtu: u16) -> Result<()> {
    let index = existing(iface)?;
    let mut socket = Socket::open()?;
    let failed = |what| move |source: io::Error| Error::Io { what, source };
    socket.ask(|seq| rtnl::link_up(seq, index, u32::from(mtu)))?.map_err(failed("bringing the interface up"))?;
    socket.ask(|seq| rtnl::set_address(seq, index, addr))?.map_err(failed("setting the interface's address"))
}

/// Comes with IPsec on Linux (XFRM).
pub fn forget_ipsec(_kernel: &Kernel) -> Result<()> {
    Err(Error::Unsupported("IPsec"))
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use tunneldeck_core::routes::Gateway;

    use super::*;

    #[test]
    fn reads_the_live_table() {
        let table = route_table().unwrap();
        assert!(table.routes.iter().all(|r| !r.iface.is_empty()), "{table:?}");
    }

    fn ip(args: &str) {
        let ok = Command::new("ip").args(args.split(' ')).status().unwrap().success();
        assert!(ok, "ip {args}");
    }

    fn cidr(s: &str) -> Ipv4Cidr {
        s.parse().unwrap()
    }

    /// Changes the routing table, so it refuses to run anywhere but in a
    /// network namespace of its own, where it is root:
    /// `unshare -rn cargo test -p tunneldeck-sys -- --ignored`.
    #[test]
    #[ignore = "changes the routing table: run it in `unshare -rn`"]
    fn changes_the_table_in_a_namespace_of_its_own() {
        let found: Vec<String> = crate::interfaces().unwrap().into_iter().map(|i| i.name).collect();
        assert_eq!(found, ["lo"], "not a new network namespace");
        // the tunnel, and a network with a gateway for the pins
        ip("link add td0 type dummy");
        ip("link add td1 type dummy");
        ip("link set td1 up");
        ip("addr add 192.0.2.10/24 dev td1");
        ip("route add default via 192.0.2.1 dev td1 metric 100");

        set_address("td0", "10.5.0.7".parse().unwrap(), 1400).unwrap();
        let td0 = crate::interfaces().unwrap().into_iter().find(|i| i.name == "td0").unwrap();
        assert_eq!(td0.ipv4, [Ipv4Addr::new(10, 5, 0, 7)]);
        // the namespace's /sys is still the machine's: asked to ip instead
        let link = Command::new("ip").args(["-o", "link", "show", "td0"]).output().unwrap();
        let link = String::from_utf8_lossy(&link.stdout);
        assert!(link.contains(",UP") && link.contains(" mtu 1400 "), "{link}");
        // set again, as after a reconnection: still one address
        set_address("td0", "10.5.0.7".parse().unwrap(), 1400).unwrap();
        let td0 = crate::interfaces().unwrap().into_iter().find(|i| i.name == "td0").unwrap();
        assert_eq!(td0.ipv4.len(), 1);

        let net = cidr("10.40.0.0/16");
        let route = Action::AddRoute { dest: net, iface: "td0".into() };
        execute(&route).unwrap();
        let twice = execute(&route).unwrap_err().to_string();
        assert!(twice.contains("exists"), "{twice}");
        let pin = Action::AddPin { dest: cidr("198.51.100.7/32"), gateway: "192.0.2.1".parse().unwrap() };
        execute(&pin).unwrap();

        let table = route_table().unwrap();
        let ours = table.exact(&net);
        assert_eq!((ours.len(), ours[0].iface.as_str()), (1, "td0"));
        assert_eq!(ours[0].gateway, Gateway::Link("td0".into()));
        assert!(ours[0].flags.static_ && !ours[0].via_tunnel());
        assert_eq!(table.lookup("10.40.9.9".parse().unwrap()).unwrap().iface, "td0");
        let pinned = table.lookup("198.51.100.7".parse().unwrap()).unwrap();
        assert_eq!(pinned.iface, "td1");
        assert_eq!(pinned.gateway, Gateway::Addr("192.0.2.1".parse().unwrap()));
        assert_eq!(table.physical_default().unwrap().iface, "td1");

        // deleting what is not there, or another's, succeeds and changes nothing
        let other = Action::DeleteRoute { dest: net, iface: "td1".into() };
        execute(&other).unwrap();
        assert_eq!(route_table().unwrap().exact(&net).len(), 1);
        let unpin = Action::DeletePin { dest: cidr("198.51.100.7/32"), gateway: "192.0.2.1".parse().unwrap() };
        for done in [Action::DeleteRoute { dest: net, iface: "td0".into() }, unpin] {
            execute(&done).unwrap();
            execute(&done).unwrap();
        }
        let table = route_table().unwrap();
        assert!(table.exact(&net).is_empty() && table.exact(&cidr("198.51.100.7/32")).is_empty());

        // an interface that is gone took its routes along
        execute(&route).unwrap();
        ip("link del td0");
        execute(&Action::DeleteRoute { dest: net, iface: "td0".into() }).unwrap();
        let gone = execute(&route).unwrap_err().to_string();
        assert!(gone.contains("does not exist"), "{gone}");
        assert!(set_address("td0", "10.5.0.7".parse().unwrap(), 1400).is_err());
        assert!(execute(&Action::AddRoute { dest: net, iface: "td0;x".into() }).is_err());
    }
}
