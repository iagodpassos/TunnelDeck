//! What systemd-resolved holds, as DNS entries, and the record of which
//! link each of the service's own entries went to.
//!
//! resolved keeps DNS settings per link, where macOS keeps them per entry.
//! So, before setting a link, the service writes down which link its entry
//! `tunneldeck-<id>` goes to, in a folder only root writes and everyone
//! reads (there is no secret in it). By that record the audit tells the
//! service's entries from the system's, the cleaning finds them again, and
//! a link that is gone, or whose name another interface took since, is
//! never touched. Plain data, tested on every system.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;

use tunneldeck_core::apply::DNS_KEY_PREFIX;
use tunneldeck_core::system::{DnsKey, Resolver};
use tunneldeck_core::validate;

pub const REGISTRY: &str = "/run/tunneldeck/dns";
/// Linux's address families, as resolved gives them.
pub const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;

/// One of the service's entries, and the link it went to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Own {
    pub key: String,
    pub index: u32,
    pub iface: String,
}

pub fn is_key(key: &str) -> bool {
    key.strip_prefix(DNS_KEY_PREFIX).is_some_and(|id| validate::id(id).is_ok())
}

/// Written whole or not at all.
pub fn record(dir: &Path, own: &Own) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o755).create(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
    let temp = dir.join(format!(".{}.new", own.key));
    fs::write(&temp, format!("{} {}\n", own.index, own.iface))?;
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o644))?;
    fs::rename(&temp, dir.join(&own.key))
}

pub fn forget(dir: &Path, key: &str) -> io::Result<()> {
    match fs::remove_file(dir.join(key)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        done => done,
    }
}

pub fn recorded(dir: &Path, key: &str) -> io::Result<Option<Own>> {
    match fs::read_to_string(dir.join(key)) {
        Ok(text) => Ok(parse(key, &text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn all_recorded(dir: &Path) -> Vec<Own> {
    let Ok(entries) = fs::read_dir(dir) else { return Vec::new() };
    let mut out: Vec<Own> = entries
        .flatten()
        .filter_map(|e| {
            let key = e.file_name().into_string().ok().filter(|k| is_key(k))?;
            parse(&key, &fs::read_to_string(e.path()).ok()?)
        })
        .collect();
    out.sort_by(|a, b| a.key.cmp(&b.key));
    out
}

fn parse(key: &str, text: &str) -> Option<Own> {
    let (index, iface) = text.trim_end().split_once(' ')?;
    Some(Own { key: key.to_owned(), index: index.parse().ok()?, iface: iface.to_owned() })
}

/// resolved's manager properties `DNS` (link, family, address) and
/// `Domains` (link, domain, for routing only); link 0 holds the settings of
/// no link in particular.
#[derive(Debug, Default)]
pub struct Links {
    pub dns: Vec<(i32, i32, Vec<u8>)>,
    pub domains: Vec<(i32, String, bool)>,
}

impl Links {
    fn indexes(&self) -> BTreeSet<i32> {
        self.dns.iter().map(|d| d.0).chain(self.domains.iter().map(|d| d.0)).collect()
    }

    fn servers(&self, link: i32) -> Vec<IpAddr> {
        self.dns.iter().filter(|d| d.0 == link).filter_map(|(_, family, bytes)| address(*family, bytes)).collect()
    }

    /// Every domain of the link, and those also searched.
    fn domains(&self, link: i32) -> (Vec<String>, Vec<String>) {
        let of_link = || self.domains.iter().filter(move |d| d.0 == link);
        let all = of_link().map(|d| d.1.clone()).collect();
        let searched = of_link().filter(|d| !d.2).map(|d| d.1.clone()).collect();
        (all, searched)
    }

    /// Those for routing only, which the system's entries are limited to.
    fn routing_only(&self, link: i32) -> Vec<String> {
        self.domains.iter().filter(|d| d.0 == link && d.2).map(|d| d.1.clone()).collect()
    }
}

fn address(family: i32, bytes: &[u8]) -> Option<IpAddr> {
    match family {
        AF_INET => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?))),
        AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?))),
        _ => None,
    }
}

/// The link's name, its number when it has none any more, `None` for the
/// settings of no link.
fn link_name(link: i32, name: &impl Fn(u32) -> Option<String>) -> Option<String> {
    let index = u32::try_from(link).ok().filter(|&i| i != 0)?;
    Some(name(index).unwrap_or_else(|| index.to_string()))
}

/// The service's entries, as recorded, with what their links hold; then
/// every other link's, named `link:<interface>`, and `global`.
pub fn keys(links: &Links, own: &[Own], name: impl Fn(u32) -> Option<String>) -> Vec<DnsKey> {
    let mut claimed = BTreeSet::new();
    let mut out = Vec::new();
    for o in own {
        let mut key = DnsKey { service: o.key.clone(), iface: Some(o.iface.clone()), ..Default::default() };
        // still on its link: else it holds nothing any more
        if name(o.index).as_deref() == Some(o.iface.as_str())
            && let Ok(link) = i32::try_from(o.index)
        {
            claimed.insert(link);
            key.servers = links.servers(link);
            (key.match_domains, key.search_domains) = links.domains(link);
        }
        out.push(key);
    }
    for link in links.indexes().difference(&claimed) {
        let iface = link_name(*link, &name);
        out.push(DnsKey {
            service: iface.as_ref().map_or_else(|| "global".to_owned(), |n| format!("link:{n}")),
            servers: links.servers(*link),
            match_domains: links.routing_only(*link),
            search_domains: links.domains(*link).1,
            iface,
        });
    }
    out
}

/// One per link with servers.
pub fn resolvers(links: &Links, name: impl Fn(u32) -> Option<String>) -> Vec<Resolver> {
    links
        .indexes()
        .into_iter()
        .filter_map(|link| {
            let nameservers = links.servers(link);
            (!nameservers.is_empty()).then(|| Resolver {
                search_domains: links.domains(link).1,
                nameservers,
                iface: link_name(link, &name),
                ..Default::default()
            })
        })
        .collect()
}

/// The servers and search domains of a `resolv.conf`.
pub fn resolv_conf(text: &str) -> (Vec<IpAddr>, Vec<String>) {
    let (mut servers, mut search) = (Vec::new(), Vec::new());
    for line in text.lines() {
        let mut words = line.split_whitespace();
        match words.next() {
            Some("nameserver") => servers.extend(words.next().and_then(|w| w.parse::<IpAddr>().ok())),
            // the last one counts
            Some("search" | "domain") => search = words.map(str::to_owned).collect(),
            _ => {}
        }
    }
    (servers, search)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(index: u32) -> Option<String> {
        match index {
            2 => Some("enp0s5".into()),
            7 => Some("tun0".into()),
            9 => Some("tun1".into()),
            _ => None,
        }
    }

    fn v4(s: &str) -> Vec<u8> {
        s.parse::<Ipv4Addr>().unwrap().octets().to_vec()
    }

    fn own(key: &str, index: u32, iface: &str) -> Own {
        Own { key: key.into(), index, iface: iface.into() }
    }

    fn sample() -> Links {
        Links {
            dns: vec![
                (2, AF_INET, v4("10.211.55.1")),
                (7, AF_INET, v4("10.98.0.53")),
                (7, AF_INET6, "fd00::53".parse::<Ipv6Addr>().unwrap().octets().to_vec()),
                (8, AF_INET, v4("10.77.0.1")),
                (0, AF_INET, v4("9.9.9.9")),
                // what it cannot read is left out
                (2, 99, vec![1, 2]),
                (2, AF_INET, vec![1, 2]),
            ],
            domains: vec![
                (2, "localdomain".into(), false),
                (7, "corp.example".into(), true),
                (7, "lab.example".into(), false),
                (9, "old.example".into(), true),
            ],
        }
    }

    #[test]
    fn tells_its_entries_from_the_system() {
        // acme on its tun0; gone's tun1 is another program's now
        let mine = [own("tunneldeck-acme", 7, "tun0"), own("tunneldeck-gone", 5, "tun1")];
        let keys = keys(&sample(), &mine, names);
        let services: Vec<&str> = keys.iter().map(|k| k.service.as_str()).collect();
        assert_eq!(services, ["tunneldeck-acme", "tunneldeck-gone", "global", "link:enp0s5", "link:8", "link:tun1"]);

        let acme = &keys[0];
        assert_eq!(acme.iface.as_deref(), Some("tun0"));
        assert_eq!(acme.servers, ["10.98.0.53".parse::<IpAddr>().unwrap(), "fd00::53".parse().unwrap()]);
        assert_eq!(acme.match_domains, ["corp.example", "lab.example"]);
        assert_eq!(acme.search_domains, ["lab.example"]);
        assert_eq!(acme.owner(), tunneldeck_core::system::KeyOwner::TunnelDeck);

        let gone = &keys[1];
        assert_eq!(gone.iface.as_deref(), Some("tun1"));
        assert!(gone.servers.is_empty() && gone.match_domains.is_empty());

        // the system's: searched domains are not a limit
        let lan = &keys[3];
        assert_eq!((lan.servers.len(), lan.iface.as_deref()), (1, Some("enp0s5")));
        assert!(lan.match_domains.is_empty());
        assert_eq!(lan.search_domains, ["localdomain"]);
        assert_eq!(lan.owner(), tunneldeck_core::system::KeyOwner::System);
        assert_eq!(keys[2].iface, None);
        assert_eq!(keys[5].match_domains, ["old.example"]);
    }

    #[test]
    fn one_resolver_per_link_with_servers() {
        let r = resolvers(&sample(), names);
        let ifaces: Vec<Option<&str>> = r.iter().map(|r| r.iface.as_deref()).collect();
        assert_eq!(ifaces, [None, Some("enp0s5"), Some("tun0"), Some("8")]);
        assert_eq!(r[2].search_domains, ["lab.example"]);
        assert!(resolvers(&Links::default(), names).is_empty());
    }

    #[test]
    fn reads_resolv_conf() {
        let text = "# Generated by NetworkManager\nsearch a.example b.example\nnameserver 10.211.55.1\n\
                    nameserver fe80::1%eth0\nnameserver fd00::1\noptions edns0\nsearch localdomain\n";
        let (servers, search) = resolv_conf(text);
        assert_eq!(servers, ["10.211.55.1".parse::<IpAddr>().unwrap(), "fd00::1".parse().unwrap()]);
        assert_eq!(search, ["localdomain"]);
        assert_eq!(resolv_conf(""), (vec![], vec![]));
    }

    #[test]
    fn records_where_each_entry_went() {
        let dir = std::env::temp_dir().join(format!("td-dns-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let acme = own("tunneldeck-acme", 7, "tun0");
        record(&dir, &acme).unwrap();
        record(&dir, &own("tunneldeck-beta", 12, "ppp0")).unwrap();
        // a newer one takes the place of the older
        record(&dir, &own("tunneldeck-beta", 13, "ppp1")).unwrap();
        // what is not a record of the service is not read
        fs::write(dir.join("other"), "3 eth0\n").unwrap();
        fs::write(dir.join("tunneldeck-bad"), "x\n").unwrap();
        assert_eq!(recorded(&dir, "tunneldeck-acme").unwrap(), Some(acme.clone()));
        assert_eq!(all_recorded(&dir), [acme, own("tunneldeck-beta", 13, "ppp1")]);
        let mode = fs::metadata(dir.join("tunneldeck-beta")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644);
        forget(&dir, "tunneldeck-acme").unwrap();
        forget(&dir, "tunneldeck-acme").unwrap();
        assert_eq!(recorded(&dir, "tunneldeck-acme").unwrap(), None);
        assert!(all_recorded(&dir.join("missing")).is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keys_are_the_services_own() {
        assert!(is_key("tunneldeck-acme-2"));
        for bad in ["acme", "tunneldeck-", "tunneldeck-../x", "tunneldeck-Acme", "vpn-scripts-acme"] {
            assert!(!is_key(bad), "{bad}");
        }
    }
}
