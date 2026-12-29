//! Connection profiles, as stored in `profiles.json`.
//!
//! A profile never holds a secret. It names where the credentials live and
//! carries only what does not change between connections; routes, DNS and
//! the rest come from the credential source every time: a 1Password item,
//! or, for a profile kept on this computer, its own `fields` beside the
//! secrets the system's keychain keeps for it.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::ipsec::config::IkeVersion;
use crate::validate::{self, Invalid};

pub const STORE_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stack {
    OpenVpn,
    Forti,
    Ipsec,
    Cisco,
    SonicWall,
}

impl Stack {
    pub fn label(self) -> &'static str {
        match self {
            Stack::OpenVpn => "OpenVPN",
            Stack::Forti => "FortiGate SSL",
            Stack::Ipsec => "IPsec",
            Stack::Cisco => "Cisco Secure Access",
            Stack::SonicWall => "SonicWall SSL VPN",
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
    /// Kept on this computer: what is not secret here, by the names an item
    /// would have, and the [`SECRET_FIELDS`] in the system's keychain.
    #[serde(rename = "local")]
    Local {
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        fields: BTreeMap<String, String>,
    },
}

/// The fields that are secrets: those of a profile kept on this computer
/// never go in `profiles.json`.
pub const SECRET_FIELDS: [&str; 2] = ["password", "psk"];

/// Where a profile kept on this computer has its secrets, on Linux (macOS
/// has the keychain).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretStore {
    /// The Secret Service: GNOME Keyring or KWallet.
    #[default]
    Keyring,
    /// A file of TunnelDeck's own, encrypted with a master password.
    File,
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
        #[serde(default, skip_serializing_if = "IkeVersion::is_default")]
        ike_version: IkeVersion,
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
    /// Everything comes from the credentials.
    SonicWall {},
}

impl StackParams {
    pub fn stack(&self) -> Stack {
        match self {
            StackParams::OpenVpn { .. } => Stack::OpenVpn,
            StackParams::Forti {} => Stack::Forti,
            StackParams::Ipsec { .. } => Stack::Ipsec,
            StackParams::Cisco { .. } => Stack::Cisco,
            StackParams::SonicWall {} => Stack::SonicWall,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_up: Option<KeepUp>,
    #[serde(default, skip_serializing_if = "RoutingMode::is_manual")]
    pub routing: RoutingMode,
    #[serde(flatten)]
    pub params: StackParams,
}

/// Whose word it is, what goes through the tunnel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    /// The networks the credentials list; none is discovery.
    #[default]
    Manual,
    /// The networks the server offers, for someone who was given an address
    /// and a password and no list of networks.
    Automatic,
    /// Everything, whatever the server offers, and the listed networks.
    All,
}

impl RoutingMode {
    pub fn is_manual(&self) -> bool {
        *self == RoutingMode::Manual
    }
}

/// The hours a connection is kept up in: the app connects it again when it
/// drops, and, if asked, when they begin. Only the app reads it, while it
/// runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepUp {
    /// "HH:MM", local time. Hours that end before they begin go past
    /// midnight; the same time for both is the whole day.
    pub from: String,
    pub to: String,
    /// The days the hours begin on: 1 is Monday, 7 Sunday.
    pub days: Vec<u8>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub connect_at_start: bool,
}

impl KeepUp {
    pub fn validate(&self) -> Result<(), Invalid> {
        for t in [&self.from, &self.to] {
            if minutes(t).is_none() {
                return Err(Invalid { what: "keep_up", reason: format!("{t:?} is not a time like 08:00") });
            }
        }
        if self.days.is_empty() {
            return Err(Invalid { what: "keep_up", reason: "no day".into() });
        }
        let mut seen = BTreeSet::new();
        for d in &self.days {
            if !(1..=7).contains(d) || !seen.insert(d) {
                return Err(Invalid { what: "keep_up", reason: format!("day {d}") });
            }
        }
        Ok(())
    }
}

/// Minutes since midnight of an "HH:MM".
fn minutes(t: &str) -> Option<u32> {
    let (h, m) = t.split_once(':')?;
    if h.len() != 2 || m.len() != 2 || !h.bytes().chain(m.bytes()).all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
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
        if let Some(k) = &self.keep_up {
            k.validate()?;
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
            CredentialRef::Local { fields } => {
                for (name, value) in fields {
                    let named = !name.is_empty()
                        && name.len() <= 32
                        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
                    if !named {
                        return Err(Invalid { what: "fields", reason: format!("{name:?} is not a field name") });
                    }
                    if SECRET_FIELDS.contains(&name.as_str()) {
                        return Err(Invalid { what: "fields", reason: format!("{name} is a secret: it is not kept here") });
                    }
                    validate::config_value("fields", value)?;
                }
            }
        }
        match &self.params {
            StackParams::OpenVpn { .. } | StackParams::Forti {} | StackParams::SonicWall {} => Ok(()),
            StackParams::Ipsec { ike, esp, .. } => {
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
    /// Whether 1Password is used at all. Unset, it is when a profile reads
    /// from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onepassword: Option<bool>,
    /// Linux only: unset, the keyring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<SecretStore>,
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

    /// Whether the 1Password integration is on.
    pub fn onepassword_on(&self) -> bool {
        self.settings
            .onepassword
            .unwrap_or_else(|| self.profiles.iter().any(|p| matches!(p.credential, CredentialRef::OnePassword { .. })))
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
        Profile {
            id: id.into(),
            name: id.into(),
            primary: false,
            credential: op("VPN"),
            aliases: BTreeMap::new(),
            keep_up: None,
            routing: Default::default(),
            params,
        }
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
    fn keeps_local_credentials_without_their_secrets() {
        let mut p = profile("acme", StackParams::Forti {});
        p.credential = CredentialRef::Local {
            fields: BTreeMap::from([("host".into(), "vpn.example.com".into()), ("port".into(), "10443".into())]),
        };
        p.validate().unwrap();
        let json = serde_json::to_value(&p).unwrap();
        assert_eq!(json["credential"], serde_json::json!({"source": "local",
            "fields": {"host": "vpn.example.com", "port": "10443"}}));
        assert_eq!(serde_json::from_value::<Profile>(json).unwrap(), p);
        // with nothing yet
        let bare: Profile = serde_json::from_value(serde_json::json!({"id": "b", "name": "B", "stack": "forti",
            "credential": {"source": "local"}})).unwrap();
        assert_eq!(bare.credential, CredentialRef::Local { fields: BTreeMap::new() });

        for (name, value) in [("password", "x"), ("psk", "x"), ("Host", "x"), ("", "x"), ("host", "a\nb")] {
            let mut bad = p.clone();
            bad.credential = CredentialRef::Local { fields: BTreeMap::from([(name.into(), value.into())]) };
            assert_eq!(bad.validate().unwrap_err().what, "fields", "{name}");
        }
    }

    #[test]
    fn onepassword_is_on_when_asked_or_used() {
        let mut set = ProfileSet::default();
        assert!(!set.onepassword_on());
        set.profiles.push(profile("acme", StackParams::Forti {}));
        assert!(set.onepassword_on());
        set.settings.onepassword = Some(false);
        assert!(!set.onepassword_on());
        set.profiles[0].credential = CredentialRef::Local { fields: BTreeMap::new() };
        set.settings.onepassword = None;
        assert!(!set.onepassword_on());
        set.settings.onepassword = Some(true);
        assert!(set.onepassword_on());
    }

    #[test]
    fn rejects_bad_fields() {
        let bad = [
            profile("Bad Id", StackParams::Forti {}),
            profile(
                "x",
                StackParams::Ipsec { ike_version: IkeVersion::V2, ike: "aes\nx".into(), esp: "aes256".into() },
            ),
            profile("x", cisco_params("vpn.example.com/x", "G")),
            profile("x", cisco_params("vpn.example.com", "a/../b")),
            profile("x", cisco_with(|hosts, _| hosts.push("login example.com".into()))),
            profile("x", cisco_with(|_, ua| *ua = Some("a\nb".into()))),
            Profile { credential: op("--help"), ..profile("x", StackParams::Forti {}) },
            Profile { keep_up: Some(hours("8:00", "18:00", &[1])), ..profile("x", StackParams::Forti {}) },
            Profile { keep_up: Some(hours("08:00", "24:00", &[1])), ..profile("x", StackParams::Forti {}) },
            Profile { keep_up: Some(hours("08:00", "18:00", &[])), ..profile("x", StackParams::Forti {}) },
            Profile { keep_up: Some(hours("08:00", "18:00", &[0])), ..profile("x", StackParams::Forti {}) },
            Profile { keep_up: Some(hours("08:00", "18:00", &[1, 1])), ..profile("x", StackParams::Forti {}) },
        ];
        for p in bad {
            assert!(p.validate().is_err(), "{p:?}");
        }
    }

    fn hours(from: &str, to: &str, days: &[u8]) -> KeepUp {
        KeepUp { from: from.into(), to: to.into(), days: days.to_vec(), connect_at_start: false }
    }

    #[test]
    fn keeps_its_hours() {
        let json = r#"{"id": "a", "name": "A", "stack": "forti",
            "credential": {"source": "1password", "vault": "Work", "item": "VPN A"},
            "keep_up": {"from": "22:00", "to": "06:30", "days": [1, 2, 3, 4, 5], "connect_at_start": true}}"#;
        let p: Profile = serde_json::from_str(json).unwrap();
        p.validate().unwrap();
        let k = p.keep_up.as_ref().unwrap();
        assert_eq!((k.from.as_str(), k.to.as_str(), k.connect_at_start), ("22:00", "06:30", true));
        // without hours, nothing is written for them
        let none = serde_json::to_value(Profile { keep_up: None, ..p.clone() }).unwrap();
        assert!(none.get("keep_up").is_none());
        let off = serde_json::to_value(Profile { keep_up: Some(hours("00:00", "00:00", &[7])), ..p }).unwrap();
        assert_eq!(off["keep_up"], serde_json::json!({"from": "00:00", "to": "00:00", "days": [7]}));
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
