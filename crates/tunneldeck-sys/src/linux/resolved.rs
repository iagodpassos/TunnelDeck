//! Split DNS through systemd-resolved, on the system bus (see `dns.rs`).
//!
//! The tunnel's link gets the client's servers and domains, and never
//! answers for every name (`SetLinkDefaultRoute(false)`): the resolver of
//! the machine stays the one it had. Without resolved, the routes still go
//! in and the DNS step fails with a warning.

use std::path::Path;
use std::time::Duration;

use tunneldeck_core::apply::DnsSetting;
use tunneldeck_core::system::{DnsKey, Resolver};
use zbus::blocking::Proxy;
use zbus::proxy::CacheProperties;

use super::dns::{self, AF_INET, Links, Own, REGISTRY};
use super::netlink::{index_names, index_of};
use crate::net::iface_name;
use crate::{Error, Result};

const NAME: &str = "org.freedesktop.resolve1";
const PATH: &str = "/org/freedesktop/resolve1";
const MANAGER: &str = "org.freedesktop.resolve1.Manager";

fn manager() -> zbus::Result<Proxy<'static>> {
    let bus = zbus::blocking::connection::Builder::system()?.method_timeout(Duration::from_secs(5)).build()?;
    zbus::blocking::proxy::Builder::new(&bus)
        .destination(NAME)?
        .path(PATH)?
        .interface(MANAGER)?
        .cache_properties(CacheProperties::No)
        .build()
}

/// The D-Bus name of an error, however zbus carries it.
fn error_name(e: &zbus::Error) -> Option<String> {
    match e {
        zbus::Error::MethodError(name, ..) => Some(name.to_string()),
        zbus::Error::FDO(e) => match e.as_ref() {
            zbus::fdo::Error::ZBus(inner) => error_name(inner),
            e => Some(zbus::DBusError::name(e).to_string()),
        },
        _ => None,
    }
}

/// resolved is not installed or not running, or there is no system bus.
fn absent(e: &zbus::Error) -> bool {
    if matches!(e, zbus::Error::InputOutput(_)) {
        return true;
    }
    error_name(e).is_some_and(|name| {
        matches!(
            name.as_str(),
            "org.freedesktop.DBus.Error.ServiceUnknown"
                | "org.freedesktop.DBus.Error.NameHasNoOwner"
                | "org.freedesktop.systemd1.NoSuchUnit"
        ) || name.starts_with("org.freedesktop.DBus.Error.Spawn")
    })
}

fn no_such_link(e: &zbus::Error) -> bool {
    error_name(e).as_deref() == Some("org.freedesktop.resolve1.NoSuchLink")
}

fn failed(e: zbus::Error) -> Error {
    let reason = if absent(&e) {
        "not running: the tunnel's names do not resolve (its routes are in place)".to_owned()
    } else {
        e.to_string()
    };
    Error::Other { what: "systemd-resolved", reason }
}

fn checked_key(key: &str) -> Result<()> {
    if dns::is_key(key) { Ok(()) } else { Err(Error::Other { what: "DNS key", reason: format!("{key:?}") }) }
}

fn record_failed(source: std::io::Error) -> Error {
    Error::Io { what: "the DNS record", source }
}

pub fn set(dns: &DnsSetting) -> Result<()> {
    checked_key(&dns.key)?;
    let iface = iface_name(&dns.iface)?;
    let gone = || Error::Other { what: "interface", reason: format!("{iface} does not exist") };
    let index = index_of(iface).ok_or_else(gone)?;
    let link = i32::try_from(index).map_err(|_| gone())?;
    let manager = manager().map_err(failed)?;
    let registry = Path::new(REGISTRY);
    // written down first, like the journal: what is set is always found again
    dns::record(registry, &Own { key: dns.key.clone(), index, iface: iface.to_owned() }).map_err(record_failed)?;
    let mut domains: Vec<(&str, bool)> = dns.domains.iter().map(|d| (d.as_str(), dns.match_only)).collect();
    if dns.all {
        // the root, for routing only: every name goes to this link
        domains.push((".", true));
    }
    let servers: Vec<(i32, Vec<u8>)> = dns.servers.iter().map(|s| (AF_INET, s.octets().to_vec())).collect();
    let applied = (|| -> zbus::Result<()> {
        // the link for every name only when all the traffic goes through it
        manager.call_method("SetLinkDefaultRoute", &(link, dns.all))?;
        manager.call_method("SetLinkLLMNR", &(link, "no"))?;
        manager.call_method("SetLinkMulticastDNS", &(link, "no"))?;
        manager.call_method("SetLinkDomains", &(link, &domains))?;
        manager.call_method("SetLinkDNS", &(link, &servers))?;
        Ok(())
    })();
    if let Err(e) = applied {
        // half set is not set
        let _ = manager.call_method("RevertLink", &(link,));
        let _ = dns::forget(registry, &dns.key);
        return Err(failed(e));
    }
    Ok(())
}

/// Puts the link back as it was, if it is still the one recorded: a link
/// that is gone took its settings along, and one with the same name since
/// is another program's.
pub fn remove(key: &str) -> Result<()> {
    checked_key(key)?;
    let registry = Path::new(REGISTRY);
    let Some(own) = dns::recorded(registry, key).map_err(record_failed)? else { return Ok(()) };
    if index_of(&own.iface) == Some(own.index)
        && let Ok(link) = i32::try_from(own.index)
    {
        match manager().and_then(|m| m.call_method("RevertLink", &(link,))) {
            Ok(_) => {}
            Err(e) if no_such_link(&e) || absent(&e) => {}
            Err(e) => return Err(failed(e)),
        }
    }
    dns::forget(registry, key).map_err(record_failed)
}

pub fn flush() -> Result<()> {
    manager().and_then(|m| m.call_method("FlushCaches", &())).map(drop).map_err(failed)
}

/// What resolved holds; `None` without it.
fn links() -> Result<Option<Links>> {
    let read = manager().and_then(|m| Ok(Links { dns: m.get_property("DNS")?, domains: m.get_property("Domains")? }));
    match read {
        Ok(links) => Ok(Some(links)),
        Err(e) if absent(&e) => Ok(None),
        Err(e) => Err(failed(e)),
    }
}

fn resolv_conf() -> (Vec<std::net::IpAddr>, Vec<String>) {
    std::fs::read_to_string("/etc/resolv.conf").map(|t| dns::resolv_conf(&t)).unwrap_or_default()
}

pub fn dns_keys() -> Result<Vec<DnsKey>> {
    let own = dns::all_recorded(Path::new(REGISTRY));
    let names = index_names();
    let name = |i: u32| names.get(&i).cloned();
    Ok(match links()? {
        Some(links) => dns::keys(&links, &own, name),
        // the service's entries are records alone, and the system's DNS is
        // what resolv.conf says
        None => {
            let mut keys = dns::keys(&Links::default(), &own, name);
            let (servers, search_domains) = resolv_conf();
            if !servers.is_empty() {
                keys.push(DnsKey { service: "resolv.conf".into(), servers, search_domains, ..Default::default() });
            }
            keys
        }
    })
}

pub fn resolvers() -> Result<Vec<Resolver>> {
    let names = index_names();
    Ok(match links()? {
        Some(links) => dns::resolvers(&links, |i| names.get(&i).cloned()),
        None => {
            let (nameservers, search_domains) = resolv_conf();
            vec![Resolver { nameservers, search_domains, ..Default::default() }]
        }
    })
}

/// Distributions manage `resolv.conf` in too many ways to judge it, and the
/// service never writes to it.
pub fn resolv_conf_head() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::process::Command;

    use super::*;

    /// With resolved or without it, the DNS can be read.
    #[test]
    fn reads_the_live_configuration() {
        let keys = dns_keys().unwrap();
        let resolvers = resolvers().unwrap();
        eprintln!("{keys:#?}\n{resolvers:#?}");
        assert!(!resolvers.is_empty());
    }

    fn run(program: &str, args: &str) -> String {
        let out = Command::new(program).args(args.split(' ')).output().unwrap();
        assert!(out.status.success(), "{program} {args}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Changes the machine's DNS, on a dummy link of its own that it takes
    /// away after: as root, with resolved running, from the built test
    /// program (`sudo target/debug/deps/tunneldeck_sys-* --ignored split_dns`).
    #[test]
    #[ignore = "needs root and systemd-resolved: changes the machine's DNS"]
    fn split_dns_on_a_link_of_its_own() {
        let link = "tdtest0";
        let key = "tunneldeck-l1-test";
        run("ip", &format!("link add {link} type dummy"));
        let checked = std::panic::catch_unwind(|| {
            run("ip", &format!("link set {link} up"));
            let mut dns = DnsSetting {
                key: key.into(),
                servers: vec![Ipv4Addr::new(192, 0, 2, 53)],
                domains: vec!["corp.example".into(), "lab.example".into()],
                match_only: true,
                all: false,
                iface: link.into(),
            };
            set(&dns).unwrap();
            let keys = dns_keys().unwrap();
            let ours = keys.iter().find(|k| k.service == key).expect("its own entry");
            assert_eq!(ours.servers, [IpAddr::from([192, 0, 2, 53])]);
            assert_eq!((ours.match_domains.len(), ours.search_domains.len()), (2, 0));
            assert_eq!(ours.iface.as_deref(), Some(link));
            // never the link for every name
            let status = run("resolvectl", &format!("status {link}"));
            for want in ["-DefaultRoute", "-LLMNR", "-mDNS", "~corp.example", "~lab.example", "192.0.2.53"] {
                assert!(status.contains(want), "{want}: {status}");
            }
            flush().unwrap();

            // again, searched as well, as a reconnection may
            dns.match_only = false;
            set(&dns).unwrap();
            let keys = dns_keys().unwrap();
            let ours = keys.iter().find(|k| k.service == key).unwrap();
            assert_eq!(ours.search_domains, ["corp.example", "lab.example"]);

            remove(key).unwrap();
            remove(key).unwrap();
            assert!(!dns_keys().unwrap().iter().any(|k| k.service == key));
            let status = run("resolvectl", &format!("status {link}"));
            assert!(!status.contains("corp.example") && !status.contains("192.0.2.53"), "{status}");
        });
        let _ = remove(key);
        run("ip", &format!("link del {link}"));
        if let Err(panic) = checked {
            std::panic::resume_unwind(panic);
        }
    }
}
