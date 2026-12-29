//! What the service tells its clients about each connection.

use serde::{Deserialize, Serialize};

use crate::apply::Warning;
use crate::cidr::Ipv4Cidr;
use crate::openvpn::config::Dropped;
use crate::openvpn::push::Pushed;
use crate::profile::Stack;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    /// The profile's.
    pub id: String,
    pub name: String,
    pub stack: Stack,
    #[serde(flatten)]
    pub state: SessionState,
    /// When the state last changed, in seconds since the epoch.
    pub since: u64,
    #[serde(default)]
    pub iface: Option<String>,
    /// The tunnel's process, once started: the audit does not count it as
    /// a VPN started elsewhere.
    #[serde(default)]
    pub pid: Option<u32>,
    /// Through the tunnel, as installed.
    #[serde(default)]
    pub routes: Vec<Ipv4Cidr>,
    #[serde(default)]
    pub dns_domains: Vec<String>,
    /// Nothing is applied: the session is there to see what the server offers.
    #[serde(default)]
    pub discovery: bool,
    /// What the server offered.
    #[serde(default)]
    pub pushed: Option<Pushed>,
    #[serde(default)]
    pub warnings: Vec<Warning>,
    /// What was left out of the configuration.
    #[serde(default)]
    pub dropped: Vec<Dropped>,
    /// Over because the gateway refused the username, password or code:
    /// trying again as it is would only be refused again, and some gateways
    /// lock the account or the address after a few.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refused: bool,
}

impl SessionInfo {
    /// Its warnings for people, naming the other connection of `all` that
    /// has a network this one asked for.
    pub fn warnings_told(&self, all: &[SessionInfo]) -> Vec<String> {
        let other = |iface: &str| {
            all.iter().find(|s| s.id != self.id && s.iface.as_deref() == Some(iface)).map(|s| s.name.clone())
        };
        self.warnings.iter().map(|w| w.told(other)).collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SessionState {
    Starting,
    /// `step` is the stack's own name for it (openvpn's `AUTH`, `GET_CONFIG`...).
    Connecting {
        step: String,
    },
    Connected,
    Reconnecting {
        reason: String,
    },
    /// Waiting for the one-time code the gateway asked for, until `until`
    /// (seconds since the epoch); then it fails.
    NeedsCode {
        until: u64,
        /// What kind of code, when the gateway tells.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<CodeKind>,
        /// What the gateway said as it asked, when it said anything.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prompt: Option<String>,
    },
    Disconnecting,
    /// Over; it stays listed so that the user sees why.
    Failed {
        reason: String,
    },
    /// Over: the gateway no longer takes the session a login got, after it
    /// was connected. A new login brings it back.
    Expired {
        reason: String,
    },
}

/// What kind of one-time code a gateway asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeKind {
    /// The six digits an authenticator app shows.
    Totp,
}

impl SessionState {
    pub fn is_over(&self) -> bool {
        matches!(self, SessionState::Failed { .. } | SessionState::Expired { .. })
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl SessionInfo {
    pub fn new(id: &str, name: &str, stack: Stack) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            stack,
            state: SessionState::Starting,
            since: now(),
            iface: None,
            pid: None,
            routes: Vec::new(),
            dns_domains: Vec::new(),
            discovery: false,
            pushed: None,
            warnings: Vec::new(),
            dropped: Vec::new(),
            refused: false,
        }
    }

    /// Changes the state, and its time only when it really changes.
    pub fn set_state(&mut self, state: SessionState) {
        if self.state != state {
            self.state = state;
            self.since = now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_format() {
        let mut s = SessionInfo::new("acme", "Acme", Stack::OpenVpn);
        s.set_state(SessionState::Connecting { step: "AUTH".into() });
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["state"], "connecting");
        assert_eq!(json["step"], "AUTH");
        assert_eq!(json["stack"], "openvpn");
        assert_eq!(serde_json::from_value::<SessionInfo>(json).unwrap(), s);
        assert!(SessionState::Failed { reason: "x".into() }.is_over());
    }
}
