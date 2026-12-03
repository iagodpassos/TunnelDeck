//! Connection profiles, as stored in `profiles.json`.
//!
//! A profile never holds a secret. It names where the credentials live and
//! carries only what does not change between connections; routes, DNS and
//! the rest come from the credential source every time.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::validate::{self, Invalid};

pub const STORE_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stack {
    OpenVpn,
    Forti,
    Ipsec,
    Cisco,
}

impl Stack {
    pub fn label(self) -> &'static str {
        match self {
            Stack::OpenVpn => "OpenVPN",
            Stack::Forti => "FortiGate SSL",
            Stack::Ipsec => "IPsec",
            Stack::Cisco => "Cisco Secure Access",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source")]
pub enum CredentialRef {
    #[serde(rename = "1password")]
    OnePassword {
        vault: String,
        item: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
    },
}

/// Who completes the SAML login of a Cisco profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SamlEngine {
    /// The app's own browser window.
    #[default]
    Native,
    /// `openconnect-saml --authenticate json`, as a fallback.
    OpenconnectSaml,
}

/// What is specific to each stack and does not come from the credentials.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stack", rename_all = "lowercase")]
pub enum StackParams {
    OpenVpn {
        /// Overrides the credential's `ovpn_file`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ovpn_file: Option<String>,
    },
    Forti {},
    Ipsec {
        ike: String,
        esp: String,
    },
    Cisco {
        server: String,
        usergroup: String,
        #[serde(default)]
        saml_engine: SamlEngine,
        /// Where the login page may be filled in for the user; empty means
        /// [`crate::cisco::DEFAULT_IDP_HOSTS`].
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        idp_hosts: Vec<String>,
        /// The login page's User-Agent; unset means
        /// [`crate::cisco::DEFAULT_WEB_USER_AGENT`] and empty, the browser's own.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        web_user_agent: Option<String>,
    },
}

impl StackParams {
    pub fn stack(&self) -> Stack {
        match self {
            StackParams::OpenVpn { .. } => Stack::OpenVpn,
            StackParams::Forti {} => Stack::Forti,
            StackParams::Ipsec { .. } => Stack::Ipsec,
            StackParams::Cisco { .. } => Stack::Cisco,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    /// The always-on VPN, listed first.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub primary: bool,
    pub credential: CredentialRef,
    /// Canonical field name -> the name that field has in the credential.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub aliases: BTreeMap<String, String>,
    #[serde(flatten)]
    pub params: StackParams,
}

impl Profile {
    pub fn stack(&self) -> Stack {
        self.params.stack()
    }

    pub fn validate(&self) -> Result<(), Invalid> {
        validate::id(&self.id)?;
        if self.name.trim().is_empty() {
            return Err(Invalid { what: "name", reason: "empty".into() });
        }
        match &self.credential {
            CredentialRef::OnePassword { vault, item, account } => {
                for (what, v) in [("vault", Some(vault)), ("item", Some(item)), ("account", account.as_ref())] {
                    if let Some(v) = v {
                        // a leading '-' would be read by `op` as an option
                        if v.is_empty() || v.starts_with('-') {
                            return Err(Invalid { what, reason: format!("{v:?}") });
                        }
                        validate::config_value(what, v)?;
                    }
                }
            }
        }
        match &self.params {
            StackParams::OpenVpn { .. } | StackParams::Forti {} => Ok(()),
            StackParams::Ipsec { ike, esp } => {
                validate::proposals(ike)?;
                validate::proposals(esp)
            }
            StackParams::Cisco { server, usergroup, idp_hosts, web_user_agent, .. } => {
                validate::host(server)?;
                let ok = !usergroup.is_empty()
                    && usergroup.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
                if !ok {
                    return Err(Invalid { what: "usergroup", reason: format!("{usergroup:?}") });
                }
                for h in idp_hosts {
                    validate::domain(h).map_err(|e| Invalid { what: "identity provider host", reason: e.reason })?;
                }
                match web_user_agent {
                    Some(ua) if ua.len() > 512 || !ua.bytes().all(|b| (b' '..=b'~').contains(&b)) => {
                        Err(Invalid { what: "web user agent", reason: "printable ASCII only, up to 512 characters".into() })
                    }
                    _ => Ok(()),
                }
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Hosts pinned to the physical gateway whatever the tunnels claim
    /// (a DNS server at home, for instance).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub always_local_hosts: Vec<Ipv4Addr>,
    /// Absolute path of the 1Password CLI; apps do not inherit the shell's
    /// PATH, so it is looked for in the usual places when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_path: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSet {
    pub version: u32,
    #[serde(default)]
    pub settings: Settings,
    #[serde(default)]
    pub profiles: Vec<Profile>,
}

impl Default for ProfileSet {
    fn default() -> Self {
        Self { version: STORE_VERSION, settings: Settings::default(), profiles: Vec::new() }
    }
}

impl ProfileSet {
    pub fn get(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    /// Primary first, then by name.
    pub fn sorted(&self) -> Vec<&Profile> {
        let mut v: Vec<_> = self.profiles.iter().collect();
        v.sort_by_key(|p| (!p.primary, p.name.to_lowercase()));
        v
    }

    pub fn validate(&self) -> Result<(), Invalid> {
        if self.version != STORE_VERSION {
            return Err(Invalid { what: "profile store version", reason: self.version.to_string() });
        }
        let mut seen = BTreeSet::new();
        for p in &self.profiles {
            p.validate().map_err(|e| Invalid { what: e.what, reason: format!("{} (profile {:?})", e.reason, p.id) })?;
            if !seen.insert(&p.id) {
                return Err(Invalid { what: "id", reason: format!("{:?} is used twice", p.id) });
            }
        }
        if self.profiles.iter().filter(|p| p.primary).count() > 1 {
            return Err(Invalid { what: "primary", reason: "only one profile can be the primary".into() });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(item: &str) -> CredentialRef {
        CredentialRef::OnePassword { vault: "Work".into(), item: item.into(), account: None }
    }

    fn cisco_params(server: &str, usergroup: &str) -> StackParams {
        StackParams::Cisco {
            server: server.into(),
            usergroup: usergroup.into(),
            saml_engine: SamlEngine::Native,
            idp_hosts: Vec::new(),
            web_user_agent: None,
        }
    }

    fn cisco_with(change: impl FnOnce(&mut Vec<String>, &mut Option<String>)) -> StackParams {
        let mut params = cisco_params("vpn.example.com", "G");
        if let StackParams::Cisco { idp_hosts, web_user_agent, .. } = &mut params {
            change(idp_hosts, web_user_agent);
        }
        params
    }

    fn profile(id: &str, params: StackParams) -> Profile {
        Profile { id: id.into(), name: id.into(), primary: false, credential: op("VPN"), aliases: BTreeMap::new(), params }
    }

    #[test]
    fn json_is_flat_and_round_trips() {
        let json = r#"{
          "version": 1,
          "settings": {"always_local_hosts": ["192.0.2.53"]},
          "profiles": [
            {"id": "acme", "name": "ACME", "credential": {"source": "1password", "vault": "Work", "item": "VPN ACME"},
             "aliases": {"port": "porta"}, "stack": "forti"},
            {"id": "hq", "name": "HQ", "primary": true,
             "credential": {"source": "1password", "vault": "Work", "item": "VPN HQ"},
             "stack": "cisco", "server": "vpn.example.com", "usergroup": "STAFF"},
            {"id": "lab", "name": "Lab", "credential": {"source": "1password", "vault": "Work", "item": "VPN Lab"},
             "stack": "ipsec", "ike": "aes256-sha256-modp2048", "esp": "aes256-sha256"},
            {"id": "ops", "name": "Ops", "credential": {"source": "1password", "vault": "Work", "item": "VPN Ops"},
             "stack": "openvpn"}
          ]
        }"#;
        let set: ProfileSet = serde_json::from_str(json).unwrap();
        set.validate().unwrap();
        assert_eq!(set.get("hq").unwrap().stack(), Stack::Cisco);
        assert!(matches!(&set.get("hq").unwrap().params,
            StackParams::Cisco { saml_engine: SamlEngine::Native, .. }));
        assert_eq!(set.sorted().iter().map(|p| p.id.as_str()).collect::<Vec<_>>(), ["hq", "acme", "lab", "ops"]);
        let back: ProfileSet = serde_json::from_str(&serde_json::to_string(&set).unwrap()).unwrap();
        assert_eq!(back, set);
    }

    #[test]
    fn rejects_bad_fields() {
        let bad = [
            profile("Bad Id", StackParams::Forti {}),
            profile("x", StackParams::Ipsec { ike: "aes\nx".into(), esp: "aes256".into() }),
            profile("x", cisco_params("vpn.example.com/x", "G")),
            profile("x", cisco_params("vpn.example.com", "a/../b")),
            profile("x", cisco_with(|hosts, _| hosts.push("login example.com".into()))),
            profile("x", cisco_with(|_, ua| *ua = Some("a\nb".into()))),
            Profile { credential: op("--help"), ..profile("x", StackParams::Forti {}) },
        ];
        for p in bad {
            assert!(p.validate().is_err(), "{p:?}");
        }
    }

    #[test]
    fn set_rules() {
        let a = profile("a", StackParams::Forti {});
        let mut set = ProfileSet { profiles: vec![a.clone(), a.clone()], ..Default::default() };
        assert!(set.validate().unwrap_err().reason.contains("twice"));
        set.profiles = vec![
            Profile { primary: true, ..a.clone() },
            Profile { primary: true, id: "b".into(), ..a },
        ];
        assert_eq!(set.validate().unwrap_err().what, "primary");
        assert!(ProfileSet { version: 99, ..Default::default() }.validate().is_err());
    }
}
