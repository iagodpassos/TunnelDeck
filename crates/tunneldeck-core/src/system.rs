//! Plain data describing the machine, filled in by `tunneldeck-sys`.

use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

/// Prefix of the DNS keys created by TunnelDeck.
pub const OWN_KEY_PREFIX: &str = "tunneldeck-";
/// Prefix of the DNS keys created by the shell scripts it replaces.
pub const SCRIPT_KEY_PREFIX: &str = "vpn-scripts-";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    pub name: String,
    #[serde(default)]
    pub ipv4: Vec<Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Process {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyOwner {
    TunnelDeck,
    Scripts,
    System,
}

/// Per-service DNS settings (`State:/Network/Service/<service>/DNS`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsKey {
    pub service: String,
    #[serde(default)]
    pub servers: Vec<IpAddr>,
    /// Domains this entry is scoped to (split DNS).
    #[serde(default)]
    pub match_domains: Vec<String>,
    #[serde(default)]
    pub search_domains: Vec<String>,
    /// The tunnel the entry was created for, when its creator recorded it.
    #[serde(default)]
    pub iface: Option<String>,
}

impl DnsKey {
    pub fn owner(&self) -> KeyOwner {
        if self.service.starts_with(OWN_KEY_PREFIX) {
            KeyOwner::TunnelDeck
        } else if self.service.starts_with(SCRIPT_KEY_PREFIX) {
            KeyOwner::Scripts
        } else {
            KeyOwner::System
        }
    }
}

/// A resolver as the system applies it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolver {
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub search_domains: Vec<String>,
    #[serde(default)]
    pub nameservers: Vec<IpAddr>,
    #[serde(default)]
    pub iface: Option<String>,
    /// Only used by queries already bound to `iface`.
    #[serde(default)]
    pub scoped: bool,
}
