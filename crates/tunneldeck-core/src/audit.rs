//! What is connected outside TunnelDeck, and what dead sessions left behind.
//!
//! Every check is scoped so that nothing owned by a live session is called
//! dirt: with several VPNs up at once, blocking a connection over another
//! one's legitimate state would be worse than the dirt itself.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use serde::Serialize;

use crate::profile::Stack;
use crate::routes::{RouteSnapshot, is_tunnel_iface};
use crate::session_file::SessionFile;
use crate::system::{DnsKey, Interface, KeyOwner, Process, Resolver};

/// Everything the audit looks at, collected beforehand.
#[derive(Clone, Debug, Default)]
pub struct Input {
    pub interfaces: Vec<Interface>,
    pub dns_keys: Vec<DnsKey>,
    pub resolvers: Vec<Resolver>,
    pub processes: Vec<Process>,
    pub routes: RouteSnapshot,
    /// First line of the generated `resolv.conf`, when there is one.
    pub resolv_conf_head: Option<String>,
    /// Temporary client configurations holding a password in clear text.
    pub leaked_configs: Vec<String>,
    /// Session files left by the shell scripts.
    pub sessions: Vec<SessionFile>,
    /// Hosts that legitimately stay local even when a catch-all covers them.
    pub always_local: Vec<Ipv4Addr>,
    /// The tunnels TunnelDeck's service runs, which are not external.
    pub own_pids: Vec<u32>,
}

/// A VPN running outside TunnelDeck.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct External {
    pub stack: Stack,
    /// Connection name, when the script that started it keeps a session file.
    pub conn: Option<String>,
    pub iface: Option<String>,
    pub pid: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DirtKind {
    /// A nameserver was prepended to the generated `resolv.conf`.
    ResolvConfPrepended,
    OrphanPppd { pppd: usize, openfortivpn: usize },
    LeakedConfig { path: String },
    /// A DNS entry whose tunnel is gone.
    OrphanDnsKey { service: String, owner: KeyOwner, iface: Option<String> },
    /// A VPN's nameserver in an unscoped entry: all DNS goes into the tunnel.
    LeakedNameserver { service: String, server: Ipv4Addr, iface: String },
    /// A resolver bound to a tunnel interface that no longer exists.
    DeadResolver { iface: String },
    /// A script's session file whose interface is gone.
    StaleSession { conn: String, iface: String },
}

/// Who may take it away. Nothing else is TunnelDeck's to remove: what
/// other tools left is theirs to clean.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Remedy {
    /// The service: a DNS entry of a session of its own that is over.
    Service,
    /// The app, as the user: a file of the user's, holding a password.
    RemoveFile,
}

impl DirtKind {
    pub fn remedy(&self) -> Option<Remedy> {
        match self {
            DirtKind::OrphanDnsKey { owner: KeyOwner::TunnelDeck, .. } => Some(Remedy::Service),
            DirtKind::LeakedConfig { .. } => Some(Remedy::RemoveFile),
            _ => None,
        }
    }

    /// Whether connecting on top of it is likely to misbehave.
    pub fn is_blocking(&self) -> bool {
        !matches!(self, DirtKind::StaleSession { .. })
    }

    pub fn describe(&self) -> String {
        match self {
            DirtKind::ResolvConfPrepended => "a nameserver was prepended to resolv.conf".into(),
            DirtKind::OrphanPppd { pppd, openfortivpn } => {
                format!("orphan pppd: {pppd} running for {openfortivpn} openfortivpn")
            }
            DirtKind::LeakedConfig { path } => format!("temporary configuration with a password: {path}"),
            DirtKind::OrphanDnsKey { service, iface: Some(iface), .. } => {
                format!("DNS entry {service} belongs to {iface}, which is gone")
            }
            DirtKind::OrphanDnsKey { service, iface: None, .. } => format!("DNS entry {service} has no tunnel"),
            DirtKind::LeakedNameserver { service, server, iface } => {
                format!("VPN nameserver {server} ({iface}) leaked into DNS entry {service}")
            }
            DirtKind::DeadResolver { iface } => format!("a resolver is bound to {iface}, which is gone"),
            DirtKind::StaleSession { conn, iface } => {
                format!("session file of {conn} points to {iface}, which is gone")
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Dirt {
    #[serde(flatten)]
    pub kind: DirtKind,
    pub blocking: bool,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remedy: Option<Remedy>,
}

impl From<DirtKind> for Dirt {
    fn from(kind: DirtKind) -> Self {
        Dirt { blocking: kind.is_blocking(), text: kind.describe(), remedy: kind.remedy(), kind }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub external: Vec<External>,
    pub dirt: Vec<Dirt>,
}

pub fn audit(input: &Input) -> Report {
    Report { external: external(input), dirt: dirt(input).into_iter().map(Dirt::from).collect() }
}

fn stack_of(name: &str) -> Option<Stack> {
    match name {
        "openvpn" => Some(Stack::OpenVpn),
        "openfortivpn" => Some(Stack::Forti),
        "openconnect" => Some(Stack::Cisco),
        "ipsec" => Some(Stack::Ipsec),
        _ => None,
    }
}

fn external(input: &Input) -> Vec<External> {
    let alive = |iface: &str| input.interfaces.iter().any(|i| i.name == iface);
    let mut out: Vec<External> = input
        .sessions
        .iter()
        .filter(|s| alive(&s.iface))
        .filter_map(|s| {
            Some(External {
                stack: stack_of(&s.stack)?,
                conn: Some(s.conn.clone()),
                iface: Some(s.iface.clone()),
                pid: s.pid,
            })
        })
        .collect();

    // Clients started without a session file. A session file does not say
    // which process is its own, so only the surplus is reported, and
    // without a pid unless every process of that stack is in the surplus.
    for stack in [Stack::OpenVpn, Stack::Forti, Stack::Cisco] {
        let running: Vec<_> = input
            .processes
            .iter()
            .filter(|p| stack_of(&p.name) == Some(stack))
            .filter(|p| !input.own_pids.contains(&p.pid))
            .collect();
        let known = out.iter().filter(|e| e.stack == stack).count();
        for p in running.iter().skip(known) {
            let pid = (known == 0).then_some(p.pid);
            out.push(External { stack, conn: None, iface: None, pid });
        }
    }
    out
}

fn dirt(input: &Input) -> Vec<DirtKind> {
    let exists = |iface: &str| input.interfaces.iter().any(|i| i.name == iface);
    let running = |name: &str| input.processes.iter().filter(|p| p.name == name).count();
    let mut out = Vec::new();

    if input.resolv_conf_head.as_deref().is_some_and(|l| !l.starts_with('#')) {
        out.push(DirtKind::ResolvConfPrepended);
    }

    // one started by another program still running, such as the service's
    // own tunnel of a SonicWall connection, is that program's to end
    let kept = |p: &&crate::system::Process| {
        p.ppid > 1 && input.processes.iter().any(|parent| parent.pid == p.ppid && parent.name != "openfortivpn")
    };
    let pppd = running("pppd") - input.processes.iter().filter(|p| p.name == "pppd").filter(kept).count();
    let openfortivpn = running("openfortivpn");
    if pppd > openfortivpn {
        out.push(DirtKind::OrphanPppd { pppd, openfortivpn });
    }
    // with a client running, the file may be the one it was started with
    if openfortivpn == 0 {
        out.extend(input.leaked_configs.iter().map(|path| DirtKind::LeakedConfig { path: path.clone() }));
    }

    let any_tunnel = input.interfaces.iter().any(|i| is_tunnel_iface(&i.name));
    for key in &input.dns_keys {
        match key.owner() {
            KeyOwner::System => out.extend(leaked_nameservers(key, input)),
            owner => {
                let orphan = match &key.iface {
                    Some(iface) => !exists(iface),
                    None => !any_tunnel,
                };
                if orphan {
                    out.push(DirtKind::OrphanDnsKey {
                        service: key.service.clone(),
                        owner,
                        iface: key.iface.clone(),
                    });
                }
            }
        }
    }

    let dead: BTreeSet<_> = input
        .resolvers
        .iter()
        .filter_map(|r| r.iface.as_deref())
        .filter(|i| is_tunnel_iface(i) && !exists(i))
        .collect();
    out.extend(dead.into_iter().map(|iface| DirtKind::DeadResolver { iface: iface.to_owned() }));

    out.extend(
        input
            .sessions
            .iter()
            .filter(|s| !exists(&s.iface))
            .map(|s| DirtKind::StaleSession { conn: s.conn.clone(), iface: s.iface.clone() }),
    );
    out
}

/// Entries limited to some domains, or belonging to a tunnel (other VPN
/// apps create those), are meant to reach their servers through it.
fn leaked_nameservers(key: &DnsKey, input: &Input) -> Vec<DirtKind> {
    if !key.match_domains.is_empty() || key.iface.as_deref().is_some_and(is_tunnel_iface) {
        return Vec::new();
    }
    key.servers
        .iter()
        .filter_map(|s| match s {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        })
        .filter(|s| !input.always_local.contains(s))
        .filter_map(|server| {
            let route = input.routes.lookup(server).filter(|r| r.via_tunnel())?;
            Some(DirtKind::LeakedNameserver {
                service: key.service.clone(),
                server,
                iface: route.iface.clone(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::test_util::sample;

    fn input(ifaces: &[&str]) -> Input {
        Input {
            interfaces: ifaces.iter().map(|n| Interface { name: (*n).into(), ipv4: vec![] }).collect(),
            routes: sample(),
            resolv_conf_head: Some("#".into()),
            ..Default::default()
        }
    }

    fn key(service: &str, servers: &[&str], iface: Option<&str>) -> DnsKey {
        DnsKey {
            service: service.into(),
            servers: servers.iter().map(|s| s.parse().unwrap()).collect(),
            iface: iface.map(Into::into),
            ..Default::default()
        }
    }

    fn proc(pid: u32, name: &str) -> Process {
        Process { pid, ppid: 1, name: name.into() }
    }

    fn session(conn: &str, stack: &str, iface: &str) -> SessionFile {
        SessionFile { conn: conn.into(), stack: stack.into(), iface: iface.into(), ..Default::default() }
    }

    fn kinds(i: &Input) -> Vec<DirtKind> {
        audit(i).dirt.into_iter().map(|d| d.kind).collect()
    }

    #[test]
    fn clean_machine() {
        let mut i = input(&["en0", "utun4", "utun6"]);
        i.dns_keys = vec![
            key("AAAA-BBBB", &["192.168.50.1"], None),
            key("tunneldeck-acme", &["10.99.1.10"], Some("utun6")),
            key("vpn-scripts-lab", &["10.99.1.10"], Some("utun6")),
        ];
        assert_eq!(audit(&i), Report::default());
    }

    #[test]
    fn live_script_sessions_are_external_not_dirt() {
        let mut i = input(&["en0", "utun4", "utun6", "ppp0"]);
        i.sessions = vec![session("vpn-acme", "openfortivpn", "ppp0"), session("lab", "ipsec", "utun6")];
        i.processes = vec![proc(10, "openfortivpn"), proc(11, "pppd"), proc(12, "openconnect")];
        let r = audit(&i);
        assert!(r.dirt.is_empty(), "{:?}", r.dirt);
        assert_eq!(r.external.len(), 3);
        assert_eq!(r.external[0].conn.as_deref(), Some("vpn-acme"));
        assert_eq!(r.external[2],
            External { stack: Stack::Cisco, conn: None, iface: None, pid: Some(12) });
    }

    #[test]
    fn surplus_processes_have_no_pid_when_ambiguous() {
        let mut i = input(&["utun4"]);
        i.sessions = vec![session("a", "openvpn", "utun4")];
        i.processes = vec![proc(20, "openvpn"), proc(21, "openvpn")];
        let r = audit(&i);
        assert_eq!(r.external.len(), 2);
        assert_eq!(r.external[1].pid, None);
    }

    #[test]
    fn own_children_are_not_external() {
        let mut i = input(&[]);
        // taken back after a restart of the service, so not its child
        i.processes = vec![Process { pid: 30, ppid: 1, name: "openvpn".into() }];
        i.own_pids = vec![30];
        assert!(audit(&i).external.is_empty());
        i.own_pids.clear();
        assert_eq!(audit(&i).external.len(), 1);
    }

    #[test]
    fn process_dirt() {
        let mut i = input(&["en0"]);
        i.resolv_conf_head = Some("nameserver 10.99.1.10".into());
        i.leaked_configs = vec!["/tmp/tmp.x".into()];
        i.processes = vec![proc(1, "pppd")];
        assert_eq!(kinds(&i), vec![
            DirtKind::ResolvConfPrepended,
            DirtKind::OrphanPppd { pppd: 1, openfortivpn: 0 },
            DirtKind::LeakedConfig { path: "/tmp/tmp.x".into() },
        ]);
        i.processes.push(proc(2, "openfortivpn"));
        assert_eq!(kinds(&i), vec![DirtKind::ResolvConfPrepended]);

        // the one the service's own SonicWall tunnel runs is that tunnel's
        i.processes = vec![proc(40, "tunneldeckd"), Process { pid: 41, ppid: 40, name: "pppd".into() }];
        assert!(!kinds(&i).iter().any(|k| matches!(k, DirtKind::OrphanPppd { .. })));
        // until the tunnel is gone and it stays
        i.processes.remove(0);
        assert!(kinds(&i).contains(&DirtKind::OrphanPppd { pppd: 1, openfortivpn: 0 }));
    }

    #[test]
    fn orphan_dns_keys() {
        let mut i = input(&["en0", "utun4"]);
        i.dns_keys = vec![
            key("tunneldeck-acme", &["10.99.1.10"], Some("utun9")),
            key("vpn-scripts-lab", &["10.99.1.10"], None),
        ];
        assert!(matches!(&kinds(&i)[..], [DirtKind::OrphanDnsKey { owner: KeyOwner::TunnelDeck, .. }]));
        // without any tunnel, the ownerless one is orphaned too
        i.interfaces.retain(|n| n.name == "en0");
        assert_eq!(kinds(&i).len(), 2);
    }

    #[test]
    fn leaked_nameserver_only_in_unscoped_entries() {
        let mut i = input(&["en0", "utun4", "utun6"]);
        i.dns_keys = vec![key("AAAA-BBBB", &["192.168.50.1", "10.99.1.10", "fd00::1"], None)];
        assert_eq!(kinds(&i), vec![DirtKind::LeakedNameserver {
            service: "AAAA-BBBB".into(),
            server: "10.99.1.10".parse().unwrap(),
            iface: "utun6".into(),
        }]);
        // a host that stays local is not a leak, even under a catch-all
        i.always_local = vec!["10.99.1.10".parse().unwrap()];
        assert!(kinds(&i).is_empty());
        i.always_local.clear();
        // another app's split DNS, or an entry that belongs to its tunnel
        i.dns_keys[0].match_domains = vec!["corp.example".into()];
        assert!(kinds(&i).is_empty());
        i.dns_keys = vec![key("other-app", &["10.99.1.10"], Some("utun6"))];
        assert!(kinds(&i).is_empty());
    }

    #[test]
    fn dead_resolvers_and_stale_sessions() {
        let mut i = input(&["en0", "utun4"]);
        let resolver = |iface: &str| Resolver { iface: Some(iface.into()), ..Default::default() };
        i.resolvers = vec![resolver("en0"), resolver("utun4"), resolver("utun8"), resolver("utun8"), resolver("en7")];
        i.sessions = vec![session("lab", "ipsec", "utun8")];
        let r = audit(&i);
        assert!(r.external.is_empty());
        assert_eq!(r.dirt.iter().map(|d| d.blocking).collect::<Vec<_>>(), [true, false]);
        assert_eq!(r.dirt[0].kind, DirtKind::DeadResolver { iface: "utun8".into() });
    }

    #[test]
    fn json_shape() {
        let d = Dirt::from(DirtKind::DeadResolver { iface: "utun8".into() });
        assert_eq!(serde_json::to_value(d).unwrap(), serde_json::json!({
            "kind": "dead_resolver", "iface": "utun8", "blocking": true,
            "text": "a resolver is bound to utun8, which is gone",
        }));
    }
}
