//! Reading and changing the routing table, and a tunnel's interface.

use std::io;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

use tunneldeck_core::apply::Action;
use tunneldeck_core::cidr::Ipv4Cidr;
use tunneldeck_core::ipsec::XFRM_IF_ID;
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

/// The XFRM interface of the IPsec tunnel, made anew and up; one left by a
/// service that was killed goes first (the name is the service's).
pub fn add_xfrm(iface: &str, if_id: u32) -> Result<()> {
    let name = iface_name(iface)?;
    delete_xfrm(name)?;
    let answer = Socket::open()?.ask(|seq| rtnl::add_xfrm(seq, name, if_id, XFRM_MTU))?;
    answer.map_err(|source| Error::Io { what: "making the IPsec interface", source })?;
    // charon's policies are IPv4 alone: what the kernel would send of its
    // own over IPv6 (router solicitations, MLD) is only dropped there. A
    // system without IPv6 has no such setting, and none is needed.
    let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "1");
    Ok(())
}

/// What charon's utun has on macOS.
const XFRM_MTU: u32 = 1400;

/// Takes the XFRM interface away; one that is not there is as good as
/// gone, and one by that name that is no XFRM interface is not touched.
pub fn delete_xfrm(iface: &str) -> Result<()> {
    let name = iface_name(iface)?;
    let mut socket = Socket::open()?;
    let links = socket.dump(rtnl::dump_links, rtnl::RTM_NEWLINK)?;
    let Some(link) = links.iter().filter_map(|b| rtnl::parse_link(b)).find(|l| l.name == name) else { return Ok(()) };
    if link.kind.as_deref() != Some("xfrm") {
        return Err(Error::Other { what: "interface", reason: format!("{name} is not an XFRM interface") });
    }
    match socket.ask(|seq| rtnl::delete_link(seq, link.index))? {
        Err(e) if e.raw_os_error() == Some(libc::ENODEV) => Ok(()),
        answer => answer.map_err(|source| Error::Io { what: "removing the IPsec interface", source }),
    }
}

const IP: &str = "/usr/sbin/ip";

/// What a charon that was killed left in the kernel: its SAs and policies,
/// found by the hosts, the virtual address and the interface's id. A step
/// that finds nothing fails, which is as good: what counts is that no
/// policy of the virtual address is left.
pub fn forget_ipsec(kernel: &Kernel) -> Result<()> {
    let ip = |args: &[String]| {
        Command::new(IP)
            .arg("xfrm")
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .output()
            .map_err(|source| Error::Io { what: IP, source })
    };
    // one written down before each tunnel had an interface of its own
    let kernel = &Kernel { if_id: if kernel.if_id == 0 { XFRM_IF_ID } else { kernel.if_id }, ..kernel.clone() };
    for args in kernel.ip_xfrm() {
        ip(&args)?;
    }
    let listed = ip(&["policy".to_owned(), "list".to_owned()])?;
    if kernel.left_in_xfrm(&String::from_utf8_lossy(&listed.stdout)) {
        return Err(Error::Other { what: "IPsec", reason: format!("policies of {} are still there", kernel.vip) });
    }
    Ok(())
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

    fn ip_out(args: &str) -> String {
        let out = Command::new("ip").args(args.split(' ')).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// The IPsec tunnel's interface, and what a charon that was killed
    /// leaves in the kernel. In a network namespace of its own, as above:
    /// `unshare -rn cargo test -p tunneldeck-sys -- --ignored`.
    #[test]
    #[ignore = "changes the network: run it in `unshare -rn`"]
    fn xfrm_in_a_namespace_of_its_own() {
        let found: Vec<String> = crate::interfaces().unwrap().into_iter().map(|i| i.name).collect();
        assert_eq!(found, ["lo"], "not a new network namespace");
        // the second IPsec tunnel's: each has its own
        let id = XFRM_IF_ID + 1;

        add_xfrm("tdipsec1", id).unwrap();
        let link = ip_out("-d -o link show tdipsec1");
        assert!(link.contains(",UP") && link.contains(" mtu 1400 "), "{link}");
        assert!(link.contains(&format!("xfrm if_id {id:#x}")), "{link}");
        let ipv6 = std::fs::read_to_string("/proc/sys/net/ipv6/conf/tdipsec1/disable_ipv6").unwrap();
        assert_eq!(ipv6, "1\n");
        assert!(!ip_out("-6 -o addr show dev tdipsec1").contains("inet6"));
        // again, as after a service that was killed: still one
        add_xfrm("tdipsec1", id).unwrap();
        assert_eq!(ip_out("-o link show").matches("tdipsec1").count(), 1);
        delete_xfrm("tdipsec1").unwrap();
        delete_xfrm("tdipsec1").unwrap();
        assert!(!ip_out("-o link show").contains("tdipsec1"));
        // one of that name that is not an XFRM interface is left alone
        ip("link add tdipsec1 type dummy");
        assert!(delete_xfrm("tdipsec1").is_err());
        ip("link del tdipsec1");

        // what charon puts in, and another program's with the same selector
        let (local, remote, vip) = ("192.0.2.10", "198.51.100.1", "10.9.0.5");
        let key = "0x0123456789abcdef0123456789abcdef";
        for (src, dst, spi) in [(local, remote, "0x100"), (remote, local, "0x200")] {
            ip(&format!("xfrm state add src {src} dst {dst} proto esp spi {spi} mode tunnel enc cbc(aes) {key} auth hmac(sha1) {key} if_id {id}"));
        }
        let tmpl = format!("tmpl src {local} dst {remote} proto esp mode tunnel");
        for ts in ["0.0.0.0/0", "10.20.0.0/16"] {
            ip(&format!("xfrm policy add dir out src {vip}/32 dst {ts} {tmpl} if_id {id}"));
            ip(&format!("xfrm policy add dir in src {ts} dst {vip}/32 {tmpl} if_id {id}"));
            ip(&format!("xfrm policy add dir fwd src {ts} dst {vip}/32 {tmpl} if_id {id}"));
        }
        ip(&format!("xfrm policy add dir out src {vip}/32 dst 10.20.0.0/16 {tmpl}"));
        let kernel = Kernel {
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
            vip: vip.parse().unwrap(),
            remote_ts: vec!["0.0.0.0/0".parse().unwrap(), "10.20.0.0/16".parse().unwrap()],
            if_id: id,
        };
        let other = forget_ipsec(&kernel).unwrap_err().to_string();
        assert!(other.contains("still there"), "{other}");
        let left = ip_out("xfrm policy list");
        assert_eq!(left.matches("dir ").count(), 1, "{left}");
        assert!(!left.contains("if_id"), "{left}");
        assert!(ip_out("xfrm state list").is_empty());
        ip(&format!("xfrm policy delete dir out src {vip}/32 dst 10.20.0.0/16"));
        forget_ipsec(&kernel).unwrap();
    }
}
