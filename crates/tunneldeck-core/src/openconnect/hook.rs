//! The line the service's hook prints for openconnect's script, and what
//! the service makes of it.
//!
//! The hook keeps only the variables below, and the service checks each one
//! as coming from the gateway: it is the gateway that chose them.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use crate::cidr::Ipv4Cidr;
use crate::openvpn::push::{Pushed, push_addr, push_domain};
use crate::validate::Invalid;

/// What starts the line, followed by the session's nonce and the variables
/// as a JSON object.
pub const MARK: &str = "TUNNELDECK-HOOK";

const VARS: [&str; 9] = [
    "reason",
    "TUNDEV",
    "VPNGATEWAY",
    "INTERNAL_IP4_ADDRESS",
    "INTERNAL_IP4_MTU",
    "INTERNAL_IP4_DNS",
    "CISCO_DEF_DOMAIN",
    "CISCO_SPLIT_DNS",
    "CISCO_SPLIT_INC",
];
/// More networks than any gateway sends; the rest are left out.
const MAX_SPLIT: usize = 256;
const MAX_VALUE: usize = 4096;
/// openconnect's vpnc-script uses this when the gateway sends none.
const DEFAULT_MTU: u16 = 1412;

/// The hook's line, from its environment.
pub fn line(nonce: &str, env: impl IntoIterator<Item = (String, String)>) -> String {
    let wanted = |name: &str| {
        VARS.contains(&name)
            || name.strip_prefix("CISCO_SPLIT_INC_").is_some_and(|rest| {
                let (n, field) = rest.split_once('_').unwrap_or(("", ""));
                n.parse::<usize>().is_ok_and(|n| n < MAX_SPLIT) && matches!(field, "ADDR" | "MASKLEN")
            })
    };
    let vars: BTreeMap<String, String> = env
        .into_iter()
        .filter(|(name, _)| wanted(name))
        .map(|(name, value)| (name, value.chars().take(MAX_VALUE).collect()))
        .collect();
    let json = serde_json::to_string(&vars).unwrap_or_else(|_| "{}".into());
    format!("{MARK} {nonce} {json}\n")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    PreInit,
    Connect,
    /// The connection to the gateway dropped; openconnect tries again, the
    /// tunnel's interface still there.
    AttemptReconnect,
    Reconnect,
    /// The interface is about to close.
    Disconnect,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hook {
    pub reason: Reason,
    pub tundev: Option<String>,
    pub address: Option<Ipv4Addr>,
    pub mtu: u16,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    /// `CISCO_DEF_DOMAIN`, then `CISCO_SPLIT_DNS`.
    pub domains: Vec<String>,
    /// The networks the gateway puts behind the tunnel; none means all.
    pub routes: Vec<Ipv4Cidr>,
}

impl Hook {
    pub fn pushed(&self) -> Pushed {
        Pushed {
            routes: self.routes.iter().filter(|c| !c.is_default()).copied().collect(),
            dns: self.dns.clone(),
            domains: self.domains.clone(),
            redirect_gateway: self.routes.is_empty() || self.routes.iter().any(Ipv4Cidr::is_default),
        }
    }
}

/// The hook's line in a line of openconnect's output, for this nonce: `None`
/// for any other line.
pub fn find(text: &str, nonce: &str) -> Option<Result<Hook, Invalid>> {
    let at = text.find(&format!("{MARK} {nonce} "))?;
    let json = text[at + MARK.len() + nonce.len() + 2..].trim_end();
    let bad = |reason: &str| Invalid { what: "hook line", reason: reason.into() };
    Some(serde_json::from_str::<BTreeMap<String, String>>(json).map_err(|e| bad(&e.to_string())).and_then(|v| parse(&v)))
}

/// A utun or tun interface, as the kernel names them.
fn tun_name(s: &str) -> bool {
    let digits = s.strip_prefix("utun").or_else(|| s.strip_prefix("tun"));
    digits.is_some_and(|d| (1..=4).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
}

fn parse(vars: &BTreeMap<String, String>) -> Result<Hook, Invalid> {
    let get = |name: &str| vars.get(name).map(|v| v.trim()).filter(|v| !v.is_empty());
    let reason = match get("reason") {
        Some("pre-init") => Reason::PreInit,
        Some("connect") => Reason::Connect,
        Some("attempt-reconnect") => Reason::AttemptReconnect,
        Some("reconnect") => Reason::Reconnect,
        Some("disconnect") => Reason::Disconnect,
        other => return Err(Invalid { what: "hook reason", reason: format!("{other:?}") }),
    };
    let tundev = match get("TUNDEV") {
        Some(name) if tun_name(name) => Some(name.to_owned()),
        Some(name) => return Err(Invalid { what: "tunnel interface", reason: format!("{name:?}") }),
        None => None,
    };
    let mtu = get("INTERNAL_IP4_MTU")
        .and_then(|m| m.parse::<u16>().ok())
        .filter(|m| (576..=9000).contains(m))
        .unwrap_or(DEFAULT_MTU);
    let mut dns = Vec::new();
    for word in get("INTERNAL_IP4_DNS").unwrap_or_default().split_whitespace() {
        push_addr(&mut dns, word);
    }
    let mut domains = Vec::new();
    let names = [get("CISCO_DEF_DOMAIN"), get("CISCO_SPLIT_DNS")];
    for word in names.into_iter().flatten().flat_map(|v| v.split([' ', ','])) {
        push_domain(&mut domains, word);
    }
    let count = get("CISCO_SPLIT_INC").and_then(|n| n.parse::<usize>().ok()).unwrap_or(0).min(MAX_SPLIT);
    let mut routes = Vec::new();
    for n in 0..count {
        let addr = get(&format!("CISCO_SPLIT_INC_{n}_ADDR")).and_then(|a| a.parse().ok());
        let prefix = get(&format!("CISCO_SPLIT_INC_{n}_MASKLEN")).and_then(|p| p.parse().ok());
        if let (Some(addr), Some(prefix)) = (addr, prefix)
            && let Ok(cidr) = Ipv4Cidr::containing(addr, prefix)
            && !routes.contains(&cidr)
        {
            routes.push(cidr);
        }
    }
    Ok(Hook {
        reason,
        tundev,
        address: get("INTERNAL_IP4_ADDRESS").and_then(|a| a.parse().ok()),
        mtu,
        gateway: get("VPNGATEWAY").and_then(|a| a.parse().ok()),
        dns,
        domains,
        routes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
    }

    fn connect() -> Vec<(String, String)> {
        env(&[
            ("reason", "connect"),
            ("TUNDEV", "utun7"),
            ("VPNGATEWAY", "198.51.100.7"),
            ("INTERNAL_IP4_ADDRESS", "10.70.3.4"),
            ("INTERNAL_IP4_NETMASK", "255.255.240.0"),
            ("INTERNAL_IP4_MTU", "1390"),
            ("INTERNAL_IP4_DNS", "10.70.0.53 10.70.0.54 fd00::53"),
            ("INTERNAL_IP6_ADDRESS", "fd00::7"),
            ("CISCO_DEF_DOMAIN", "corp.example"),
            ("CISCO_SPLIT_DNS", "corp.example,lab.example"),
            ("CISCO_BANNER", "Welcome"),
            ("CISCO_SPLIT_INC", "2"),
            ("CISCO_SPLIT_INC_0_ADDR", "10.70.0.0"),
            ("CISCO_SPLIT_INC_0_MASK", "255.255.0.0"),
            ("CISCO_SPLIT_INC_0_MASKLEN", "16"),
            ("CISCO_SPLIT_INC_1_ADDR", "192.0.2.9"),
            ("CISCO_SPLIT_INC_1_MASKLEN", "24"),
            ("HOME", "/var/root"),
        ])
    }

    #[test]
    fn keeps_only_what_it_needs() {
        let text = line(NONCE, connect());
        assert!(text.starts_with(&format!("{MARK} {NONCE} {{")) && text.ends_with("}\n"));
        for gone in ["NETMASK", "IP6", "BANNER", "_MASK\"", "HOME"] {
            assert!(!text.contains(gone), "{gone} in {text}");
        }
    }

    #[test]
    fn reads_the_line_back() {
        let text = line(NONCE, connect());
        // as the output has it, after something else on the same line
        let hook = find(&format!("noise {text}"), NONCE).unwrap().unwrap();
        assert_eq!(hook.reason, Reason::Connect);
        assert_eq!(hook.tundev.as_deref(), Some("utun7"));
        assert_eq!(hook.address, Some(Ipv4Addr::new(10, 70, 3, 4)));
        assert_eq!(hook.mtu, 1390);
        assert_eq!(hook.gateway, Some(Ipv4Addr::new(198, 51, 100, 7)));
        assert_eq!(hook.dns, [Ipv4Addr::new(10, 70, 0, 53), Ipv4Addr::new(10, 70, 0, 54)]);
        assert_eq!(hook.domains, ["corp.example", "lab.example"]);
        assert_eq!(hook.routes, ["10.70.0.0/16".parse().unwrap(), "192.0.2.0/24".parse().unwrap()]);
        let pushed = hook.pushed();
        assert!(!pushed.redirect_gateway);
        assert_eq!(pushed.routes.len(), 2);
    }

    #[test]
    fn trusts_no_other_line() {
        let text = line(NONCE, connect());
        assert!(find(&text, "ffffffffffffffffffffffffffffffff").is_none());
        assert!(find("Connected as 10.70.3.4, using SSL", NONCE).is_none());
        let forged = format!("{MARK} {NONCE} not json");
        assert!(find(&forged, NONCE).unwrap().is_err());
    }

    #[test]
    fn checks_each_value() {
        let with = |name: &str, value: &str| {
            let mut e = connect();
            e.retain(|(k, _)| k != name);
            e.push((name.into(), value.into()));
            find(&line(NONCE, e), NONCE).unwrap()
        };
        assert!(with("TUNDEV", "en0").is_err());
        assert!(with("TUNDEV", "utun1; rm").is_err());
        assert!(with("reason", "whatever").is_err());
        assert_eq!(with("INTERNAL_IP4_MTU", "70000").unwrap().mtu, 1412);
        assert_eq!(with("CISCO_DEF_DOMAIN", "bad..name corp.example").unwrap().domains, ["corp.example", "lab.example"]);
        // none offered: the gateway wants everything
        let all = with("CISCO_SPLIT_INC", "0").unwrap();
        assert!(all.routes.is_empty() && all.pushed().redirect_gateway);
        assert!(with("INTERNAL_IP4_ADDRESS", "10.70.3").unwrap().address.is_none());
    }
}
