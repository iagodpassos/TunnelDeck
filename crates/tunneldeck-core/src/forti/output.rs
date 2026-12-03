//! What openfortivpn prints, a line at a time.
//!
//! Its log goes to standard output with a level prefix (`INFO:   `,
//! `ERROR:  `...), flushed line by line. Its prompts come there too, with no
//! line break until they are answered: [`prompt`] recognizes the unfinished
//! line. pppd writes its own log to the same place, each line after a date
//! (`Thu Dec  3 19:56:08 2026 : `), and sometimes leaves that date in front
//! of openfortivpn's next line.

use std::net::Ipv4Addr;

use crate::cidr::{Ipv4Cidr, prefix_of_mask};
use crate::openvpn::push::{Pushed, push_addr, push_domain};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    /// `Got addresses: [10.212.134.200], ns [10.0.0.1, 0.0.0.0], ns_suffix [corp.example]`,
    /// as the PPP link is negotiated.
    Addresses { local: Option<Ipv4Addr>, dns: Vec<Ipv4Addr>, domains: Vec<String> },
    /// `Registering route 10.0.0.0/255.0.0.0 via 10.212.134.1`: a network the
    /// gateway offers. Printed only for the `pppd-ipparam` the service sets.
    Route(Ipv4Cidr),
    /// `Interface ppp0 is UP.`
    InterfaceUp(String),
    /// `Tunnel is up and running.`
    Up,
    Authenticated,
    /// The gateway turned the login down: username, password or code.
    Refused,
    /// The gateway's certificate is not one the system or the profile trusts.
    Untrusted,
    /// The digest that would make it trusted, in the lines after [`Line::Untrusted`].
    Digest(String),
    Error(String),
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prompt {
    /// Answered before it is asked: the password is written at the start.
    Password,
    /// A one-time code, sent by e-mail or SMS or shown by an app.
    Code,
}

const LEVELS: [&str; 4] = ["INFO:   ", "ERROR:  ", "WARN:   ", "DEBUG:  "];

/// An unfinished line that asks for something.
pub fn prompt(partial: &str) -> Option<Prompt> {
    if partial.ends_with("VPN account password: ") {
        Some(Prompt::Password)
    } else if partial.ends_with("Two-factor authentication token: ") {
        Some(Prompt::Code)
    } else {
        None
    }
}

/// `Thu Dec  3 19:56:08 2026`, as `ctime` writes it.
fn is_date(s: &[u8]) -> bool {
    let shape = b"Aaa Aaa 99 99:99:99 9999";
    s.len() == shape.len()
        && s.iter().zip(shape).enumerate().all(|(i, (&c, &f))| match f {
            b'A' | b'a' => c.is_ascii_alphabetic(),
            // the day may be padded with a space
            b'9' if i == 8 => c == b' ' || c.is_ascii_digit(),
            b'9' => c.is_ascii_digit(),
            _ => c == f,
        })
}

/// What is left of a line after pppd's dates.
fn without_dates(mut line: &str) -> &str {
    while line.len() > 27 && line.as_bytes()[24..27] == *b" : " && is_date(&line.as_bytes()[..24]) {
        line = &line[27..];
    }
    line
}

pub fn parse(line: &str) -> Line {
    let line = without_dates(line.trim_end_matches(['\r', '\n']));
    let (level, text) = LEVELS
        .iter()
        .find_map(|l| line.strip_prefix(l).map(|rest| (l.trim(), rest)))
        .unwrap_or(("", line));
    if let Some(rest) = text.strip_prefix("Got addresses: ") {
        return addresses(rest);
    }
    if let Some(rest) = text.strip_prefix("Registering route ") {
        return route(rest).map_or(Line::Other, Line::Route);
    }
    if let Some(name) = text.strip_prefix("Interface ").and_then(|r| r.strip_suffix(" is UP.")) {
        return Line::InterfaceUp(name.to_owned());
    }
    match text {
        "Tunnel is up and running." => return Line::Up,
        "Authenticated." => return Line::Authenticated,
        _ => {}
    }
    if level != "ERROR:" {
        return Line::Other;
    }
    if text.starts_with("Could not authenticate to gateway") || text.starts_with("Authentication failed") {
        return Line::Refused;
    }
    if text.starts_with("Gateway certificate validation failed") {
        return Line::Untrusted;
    }
    if let Some(d) = text.trim().strip_prefix("--trusted-cert ")
        && let Ok(d) = super::config::digest(d)
    {
        return Line::Digest(d);
    }
    Line::Error(text.trim().to_owned())
}

/// `[10.212.134.200], ns [10.0.0.1, 10.0.0.2], ns_suffix [a.example;b.example]`
fn addresses(rest: &str) -> Line {
    let groups: Vec<&str> = rest.split('[').skip(1).filter_map(|g| g.split(']').next()).collect();
    let local = groups.first().and_then(|g| g.trim().parse().ok()).filter(|ip: &Ipv4Addr| !ip.is_unspecified());
    let mut dns = Vec::new();
    for addr in groups.get(1).map(|g| g.split(',')).into_iter().flatten() {
        // "0.0.0.0" is a server the gateway does not have
        if addr.trim() != "0.0.0.0" {
            push_addr(&mut dns, addr.trim());
        }
    }
    let mut domains = Vec::new();
    if rest.contains("ns_suffix [") {
        for d in groups.get(2).map(|g| g.split([';', ',', ' '])).into_iter().flatten() {
            push_domain(&mut domains, d.trim());
        }
    }
    Line::Addresses { local, dns, domains }
}

/// `10.0.0.0/255.0.0.0 via 10.212.134.1`
fn route(rest: &str) -> Option<Ipv4Cidr> {
    let (dest, mask) = rest.split_whitespace().next()?.split_once('/')?;
    Ipv4Cidr::containing(dest.parse().ok()?, prefix_of_mask(mask.parse().ok()?)?).ok()
}

/// What the gateway offers, as it is printed.
#[derive(Clone, Debug, Default)]
pub struct Offer {
    pushed: Pushed,
    seen: bool,
}

impl Offer {
    /// Takes in a line; `true` when it changed the offer.
    pub fn take(&mut self, line: &Line) -> bool {
        match line {
            Line::Route(cidr) if cidr.is_default() => self.pushed.redirect_gateway = true,
            Line::Route(cidr) if !self.pushed.routes.contains(cidr) => self.pushed.routes.push(*cidr),
            Line::Addresses { dns, domains, .. } => {
                self.pushed.dns = dns.clone();
                self.pushed.domains = domains.clone();
                self.seen = true;
            }
            _ => return false,
        }
        true
    }

    /// Once the addresses came, which is after the routes: a gateway that
    /// lists no network sends everything through the tunnel.
    pub fn pushed(&self) -> Option<Pushed> {
        self.seen.then(|| {
            let mut p = self.pushed.clone();
            p.redirect_gateway |= p.routes.is_empty();
            p
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str) -> Ipv4Cidr {
        s.parse().unwrap()
    }

    #[test]
    fn reads_a_connection() {
        let log = "\
INFO:   Connected to gateway.
INFO:   Authenticated.
INFO:   Remote gateway has allocated a VPN.
INFO:   Registering route 10.50.0.0/255.255.0.0 via 10.212.134.1
INFO:   Registering route 192.0.2.10/255.255.255.255 via 10.212.134.1
INFO:   Got addresses: [10.212.134.200], ns [10.50.0.53, 0.0.0.0], ns_suffix [Corp.Example;lab.example]
INFO:   Negotiation complete.
INFO:   Interface ppp0 is UP.
INFO:   Tunnel is up and running.";
        let lines: Vec<Line> = log.lines().map(parse).collect();
        assert_eq!(lines[1], Line::Authenticated);
        assert_eq!(lines[3], Line::Route(cidr("10.50.0.0/16")));
        assert_eq!(
            lines[5],
            Line::Addresses {
                local: Some(Ipv4Addr::new(10, 212, 134, 200)),
                dns: vec![Ipv4Addr::new(10, 50, 0, 53)],
                domains: vec!["corp.example".into(), "lab.example".into()],
            }
        );
        assert_eq!(lines[7], Line::InterfaceUp("ppp0".into()));
        assert_eq!(lines[8], Line::Up);
        // after one of pppd's lines
        assert_eq!(parse("Thu Dec  3 19:56:08 2026 : INFO:   Interface ppp1 is UP."), Line::InterfaceUp("ppp1".into()));
        assert_eq!(parse("Mon Nov 30 09:05:00 2026 : Using interface ppp0"), Line::Other);
        assert_eq!(parse("Thu Dec  3 19:56:08 2026 : Thu Dec  3 19:56:08 2026 : INFO:   Authenticated."), Line::Authenticated);
        // not a date
        assert_eq!(parse("Thu Dec  3 19:56:08 20x6 : INFO:   Authenticated."), Line::Other);

        let mut offer = Offer::default();
        for line in &lines[..5] {
            offer.take(line);
        }
        assert_eq!(offer.pushed(), None);
        offer.take(&lines[5]);
        let pushed = offer.pushed().unwrap();
        assert_eq!(pushed.routes, [cidr("10.50.0.0/16"), cidr("192.0.2.10/32")]);
        assert_eq!(pushed.dns, [Ipv4Addr::new(10, 50, 0, 53)]);
        assert!(!pushed.redirect_gateway);
    }

    #[test]
    fn a_gateway_without_routes_wants_everything() {
        let mut offer = Offer::default();
        offer.take(&parse("INFO:   Got addresses: [10.212.134.200], ns [0.0.0.0, 0.0.0.0]"));
        let pushed = offer.pushed().unwrap();
        assert!(pushed.redirect_gateway && pushed.dns.is_empty() && pushed.domains.is_empty());
        let mut offer = Offer::default();
        offer.take(&parse("INFO:   Registering route 0.0.0.0/0.0.0.0 via 10.212.134.1"));
        offer.take(&parse("INFO:   Got addresses: [10.212.134.200], ns [10.1.1.1, 10.1.1.2]"));
        assert!(offer.pushed().unwrap().redirect_gateway);
    }

    #[test]
    fn reads_failures_and_prompts() {
        assert_eq!(
            parse("ERROR:  Could not authenticate to gateway. Please check the password, client certificate, etc."),
            Line::Refused
        );
        assert_eq!(
            parse("ERROR:  Gateway certificate validation failed, and the certificate digest is not in the local whitelist. If you trust it, rerun with:"),
            Line::Untrusted
        );
        let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(parse(&format!("ERROR:      --trusted-cert {digest}")), Line::Digest(digest.into()));
        assert_eq!(parse("ERROR:  SSL_connect: unexpected eof"), Line::Error("SSL_connect: unexpected eof".into()));
        // what is not an error does not become one
        assert_eq!(parse("INFO:   Could not authenticate to gateway"), Line::Other);
        assert_eq!(parse("WARN:   Bad line in configuration file"), Line::Other);

        assert_eq!(prompt("VPN account password: "), Some(Prompt::Password));
        assert_eq!(prompt("INFO:   Authenticated.\nTwo-factor authentication token: "), Some(Prompt::Code));
        assert_eq!(prompt("Two-factor authentication token"), None);
    }
}
