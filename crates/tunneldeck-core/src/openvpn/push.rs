//! What the server announced in its `PUSH_REPLY`.
//!
//! TunnelDeck applies none of it (openvpn runs with `--route-nopull`), but it
//! is what discovery shows the user to fill a new client's profile in, and
//! where the DNS servers come from when the profile names none. openvpn
//! logs the reply at verbosity 3:
//!
//! `PUSH: Received control message: 'PUSH_REPLY,route 10.0.0.0 255.0.0.0,...'`

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::cidr::{Ipv4Cidr, prefix_of_mask};
use crate::validate;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pushed {
    pub routes: Vec<Ipv4Cidr>,
    pub dns: Vec<Ipv4Addr>,
    pub domains: Vec<String>,
    /// The server wants all traffic: a default route, as a route or as
    /// `redirect-gateway`. Never followed.
    pub redirect_gateway: bool,
}

/// The reply in a log line, if the line has one.
pub fn from_log(text: &str) -> Option<Pushed> {
    let start = text.find("PUSH_REPLY,")?;
    let body = &text[start + "PUSH_REPLY,".len()..];
    // the quote openvpn wraps the message in
    let body = body.strip_suffix('\'').unwrap_or(body);
    Some(parse(body))
}

/// The comma-separated options of a reply, without `PUSH_REPLY,`.
pub fn parse(body: &str) -> Pushed {
    let mut out = Pushed::default();
    for item in body.split(',') {
        let words: Vec<&str> = item.split_whitespace().collect();
        match words[..] {
            ["route", addr, ref rest @ ..] => {
                let Ok(addr) = addr.parse::<Ipv4Addr>() else { continue };
                // no mask is a host route
                let prefix = match rest.first() {
                    None => Some(32),
                    Some(mask) => mask.parse().ok().and_then(prefix_of_mask),
                };
                match prefix.map(|p| Ipv4Cidr::containing(addr, p)) {
                    Some(Ok(cidr)) if cidr.is_default() => out.redirect_gateway = true,
                    Some(Ok(cidr)) if !out.routes.contains(&cidr) => out.routes.push(cidr),
                    _ => {}
                }
            }
            ["redirect-gateway", ..] => out.redirect_gateway = true,
            ["dhcp-option", "DNS", addr] => push_addr(&mut out.dns, addr),
            // the same thing spelled three ways
            ["dhcp-option", "DOMAIN" | "DOMAIN-SEARCH" | "ADAPTER_DOMAIN_SUFFIX", domain] => {
                push_domain(&mut out.domains, domain)
            }
            // openvpn 2.6 and later: dns server <n> address <ip>[:port] ...
            ["dns", "server", _, "address", ref addrs @ ..] => {
                for addr in addrs {
                    push_addr(&mut out.dns, addr.split(':').next().unwrap_or(addr));
                }
            }
            ["dns", "search-domains", ref domains @ ..] => {
                for domain in domains {
                    push_domain(&mut out.domains, domain);
                }
            }
            _ => {}
        }
    }
    out
}

pub(crate) fn push_addr(list: &mut Vec<Ipv4Addr>, s: &str) {
    if let Ok(addr) = s.parse()
        && !list.contains(&addr)
    {
        list.push(addr);
    }
}

pub(crate) fn push_domain(list: &mut Vec<String>, s: &str) {
    let d = s.trim_end_matches('.').to_ascii_lowercase();
    if validate::domain(&d).is_ok() && !list.contains(&d) {
        list.push(d);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_logged_reply() {
        let line = "PUSH: Received control message: 'PUSH_REPLY,route 10.60.0.0 255.255.0.0,\
                    route 192.168.40.7,route-gateway 10.8.0.1,topology subnet,ping 10,\
                    dhcp-option DNS 10.60.0.10,dhcp-option DNS 10.60.0.11,dhcp-option DNS 10.60.0.10,\
                    dhcp-option DOMAIN Corp.Example.,ifconfig 10.8.0.6 255.255.255.0,peer-id 0,cipher AES-256-GCM'";
        let p = from_log(line).unwrap();
        assert_eq!(p.routes, ["10.60.0.0/16".parse().unwrap(), "192.168.40.7/32".parse().unwrap()]);
        assert_eq!(p.dns, [Ipv4Addr::new(10, 60, 0, 10), Ipv4Addr::new(10, 60, 0, 11)]);
        assert_eq!(p.domains, ["corp.example"]);
        assert!(!p.redirect_gateway);
        assert_eq!(from_log("Initialization Sequence Completed"), None);
    }

    #[test]
    fn notices_a_full_tunnel() {
        assert!(parse("redirect-gateway def1 bypass-dhcp").redirect_gateway);
        let p = parse("route 0.0.0.0 0.0.0.0,route 10.1.2.3 255.255.255.0");
        assert!(p.redirect_gateway);
        // a host part is dropped, as the kernel would
        assert_eq!(p.routes, ["10.1.2.0/24".parse().unwrap()]);
    }

    #[test]
    fn reads_the_newer_dns_options() {
        let p = parse("dns server 0 address 10.0.0.53 10.0.0.54:5353,dns search-domains a.example b.example");
        assert_eq!(p.dns, [Ipv4Addr::new(10, 0, 0, 53), Ipv4Addr::new(10, 0, 0, 54)]);
        assert_eq!(p.domains, ["a.example", "b.example"]);
    }

    #[test]
    fn skips_what_it_cannot_use() {
        let p = parse("route vpn.example.com,route 10.0.0.0 255.0.255.0,dhcp-option DNS fe80::1,dhcp-option DOMAIN bad..name");
        assert_eq!(p, Pushed::default());
    }
}
