//! The SAs charon reports: in `list-sa` events, and in `ike-updown` and
//! `child-updown`. Each top-level section is an IKE_SA, named after its
//! connection.

use std::net::Ipv4Addr;

use crate::cidr::Ipv4Cidr;
use crate::openvpn::push::Pushed;
use crate::vici::{Message, Value};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sa {
    pub conn: String,
    pub established: bool,
    pub vips: Vec<Ipv4Addr>,
    /// A CHILD_SA is installed: traffic can flow.
    pub installed: bool,
    /// What the gateway put behind the tunnel, as negotiated.
    pub remote_ts: Vec<Ipv4Cidr>,
    /// Where IKE runs: this machine's address and the gateway's.
    pub local_host: Option<Ipv4Addr>,
    pub remote_host: Option<Ipv4Addr>,
}

impl Sa {
    /// What the gateway offers, for discovery.
    pub fn pushed(&self) -> Pushed {
        Pushed {
            routes: self.remote_ts.iter().filter(|c| !c.is_default()).copied().collect(),
            dns: Vec::new(),
            domains: Vec::new(),
            redirect_gateway: self.remote_ts.iter().any(Ipv4Cidr::is_default),
        }
    }
}

/// `10.0.0.0/8`, maybe with a protocol and port after it (`[tcp/80]`).
fn ts(s: &str) -> Option<Ipv4Cidr> {
    s.split('[').next()?.trim().parse().ok()
}

pub fn sas(message: &Message) -> Vec<Sa> {
    message
        .entries()
        .filter_map(|(conn, value)| match value {
            Value::Section(ike) => Some(sa(conn, ike)),
            _ => None,
        })
        .collect()
}

fn sa(conn: &str, ike: &Message) -> Sa {
    let mut out = Sa {
        conn: conn.to_owned(),
        established: ike.text("state") == Some("ESTABLISHED"),
        vips: ike.texts("local-vips").iter().filter_map(|v| v.parse().ok()).collect(),
        local_host: ike.text("local-host").and_then(|h| h.parse().ok()),
        remote_host: ike.text("remote-host").and_then(|h| h.parse().ok()),
        ..Sa::default()
    };
    for (_, child) in ike.section_of("child-sas").map(|c| c.entries().collect::<Vec<_>>()).unwrap_or_default() {
        let Value::Section(child) = child else { continue };
        if child.text("state") == Some("INSTALLED") {
            out.installed = true;
            for t in child.texts("remote-ts").iter().filter_map(|t| ts(t)) {
                if !out.remote_ts.contains(&t) {
                    out.remote_ts.push(t);
                }
            }
        }
    }
    out
}

/// An `ike-updown` or `child-updown` event: up or down, and the SA.
pub fn updown(message: &Message) -> (bool, Vec<Sa>) {
    (message.yes("up"), sas(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn child(state: &str, remote: &[&str]) -> Message {
        Message::new()
            .with("name", "acme")
            .with("state", state)
            .list("local-ts", ["10.99.250.1/32"])
            .list("remote-ts", remote.iter().copied())
    }

    #[test]
    fn reads_the_sas() {
        let event = Message::new().with("up", "yes").section(
            "acme",
            Message::new()
                .with("state", "ESTABLISHED")
                .with("local-host", "192.0.2.10")
                .with("remote-host", "198.51.100.1")
                .list("local-vips", ["10.99.250.1", "fd00::1"])
                .section(
                    "child-sas",
                    Message::new()
                        .section("acme-3", child("INSTALLED", &["10.20.0.0/16", "192.0.2.0/24[tcp/443]", "fd00::/8"]))
                        .section("acme-4", child("REKEYING", &["10.99.0.0/16"])),
                ),
        );
        let (up, sas) = updown(&event);
        assert!(up);
        assert_eq!(sas.len(), 1);
        let sa = &sas[0];
        assert_eq!(sa.conn, "acme");
        assert!(sa.established && sa.installed);
        assert_eq!(sa.vips, [Ipv4Addr::new(10, 99, 250, 1)]);
        assert_eq!((sa.local_host, sa.remote_host), (Some(Ipv4Addr::new(192, 0, 2, 10)), Some(Ipv4Addr::new(198, 51, 100, 1))));
        assert_eq!(sa.remote_ts, ["10.20.0.0/16".parse().unwrap(), "192.0.2.0/24".parse().unwrap()]);
        assert!(!sa.pushed().redirect_gateway);

        let down = Message::new().section("acme", Message::new().with("state", "DELETING"));
        let (up, sas) = updown(&down);
        assert!(!up && !sas[0].established && !sas[0].installed);

        let full = Sa { remote_ts: vec!["0.0.0.0/0".parse().unwrap()], ..Sa::default() };
        let p = full.pushed();
        assert!(p.redirect_gateway && p.routes.is_empty());
    }
}
