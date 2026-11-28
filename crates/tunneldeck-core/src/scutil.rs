//! Parser for `scutil --dns`, the resolvers macOS actually applies.

use crate::system::Resolver;

pub fn parse_dns(text: &str) -> Vec<Resolver> {
    let mut out: Vec<Resolver> = Vec::new();
    let mut scoped = false;
    let mut inside = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("DNS configuration") {
            scoped = line.contains("scoped");
            inside = false;
        } else if line.starts_with("resolver #") {
            out.push(Resolver { scoped, ..Default::default() });
            inside = true;
        } else if let (true, Some((key, value)), Some(r)) = (inside, line.split_once(':'), out.last_mut()) {
            let (key, value) = (key.trim(), value.trim());
            if key == "domain" {
                r.domain = Some(value.to_owned());
            } else if key.starts_with("search domain[") {
                r.search_domains.push(value.to_owned());
            } else if key.starts_with("nameserver[") {
                // IPv6 link-local addresses carry a zone ("fe80::1%en0")
                r.nameservers.extend(value.split('%').next().and_then(|a| a.parse::<std::net::IpAddr>().ok()));
            } else if key == "if_index" {
                // "23 (utun7)"
                r.iface = value.split_once('(').map(|(_, n)| n.trim_end_matches(')').to_owned());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "DNS configuration

resolver #1
  search domain[0] : home.example
  nameserver[0] : 192.0.2.53
  nameserver[1] : fe80::1%en0
  if_index : 14 (en0)
  flags    : Request A records, Request AAAA records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : corp.example
  nameserver[0] : 10.99.1.10
  flags    : Supplemental, Request A records
  reach    : 0x00000003 (Reachable,Transient Connection)
  order    : 101800

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 10.99.1.10
  if_index : 23 (utun7)
  flags    : Scoped, Request A records
";

    #[test]
    fn parses_both_sections() {
        let r = parse_dns(SAMPLE);
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].iface.as_deref(), Some("en0"));
        assert_eq!(r[0].nameservers.len(), 2);
        assert_eq!(r[0].search_domains, ["home.example"]);
        assert_eq!(r[1].domain.as_deref(), Some("corp.example"));
        assert!(!r[1].scoped && r[1].iface.is_none());
        assert!(r[2].scoped);
        assert_eq!(r[2].iface.as_deref(), Some("utun7"));
    }

    #[test]
    fn empty_output() {
        assert!(parse_dns("").is_empty());
        assert!(parse_dns("No DNS configuration available\n").is_empty());
    }
}
