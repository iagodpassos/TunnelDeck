//! What the app's settings window reads and changes: the profiles, the
//! settings they share, and a look at a profile's credentials.
//!
//! Each change reads `profiles.json` again and writes it back, so what was
//! changed elsewhere in the meantime, by hand or by `tunneldeckctl`, stays.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use tunneldeck_core::cisco;
use tunneldeck_core::onepassword::Item;
use tunneldeck_core::profile::{CredentialRef, Profile, ProfileSet, Settings, Stack, StackParams};
use tunneldeck_core::validate::{self, Invalid};

use crate::connect::{self, ItemField};
use crate::onepassword::{self, FetchError};
use crate::store::{self, StoreError};

#[derive(Debug, thiserror::Error)]
pub enum EditError {
    #[error(transparent)]
    Store(#[from] StoreError),
    /// `what` names the field, as the settings window knows it.
    #[error(transparent)]
    Invalid(#[from] Invalid),
    #[error("there is no profile {0:?}")]
    NoProfile(String),
}

impl EditError {
    /// The field it is about, if any.
    pub fn field(&self) -> Option<&'static str> {
        match self {
            EditError::Invalid(e) => Some(e.what),
            _ => None,
        }
    }
}

/// What the settings window starts from.
#[derive(Serialize)]
pub struct Editable {
    pub path: String,
    /// In the order of the file.
    pub profiles: Vec<Profile>,
    pub settings: Settings,
    /// The 1Password CLI found when no path is set.
    pub op_found: Option<String>,
    pub defaults: Defaults,
    /// The item's fields each stack reads.
    pub fields: BTreeMap<Stack, Vec<ItemField>>,
}

#[derive(Serialize)]
pub struct Defaults {
    pub idp_hosts: Vec<String>,
    pub web_user_agent: &'static str,
}

pub fn editable(path: &Path) -> Result<Editable, StoreError> {
    let set = store::load(path)?;
    Ok(editable_of(set, path, onepassword::locate(&Settings::default()).as_deref()))
}

pub fn editable_of(set: ProfileSet, path: &Path, op_found: Option<&Path>) -> Editable {
    let fields = [Stack::OpenVpn, Stack::Forti, Stack::Ipsec, Stack::Cisco]
        .into_iter()
        .map(|s| (s, connect::item_fields(s)))
        .collect();
    Editable {
        path: path.display().to_string(),
        profiles: set.profiles,
        settings: set.settings,
        op_found: op_found.map(|p| p.display().to_string()),
        defaults: Defaults {
            idp_hosts: cisco::DEFAULT_IDP_HOSTS.iter().map(|h| (*h).to_owned()).collect(),
            web_user_agent: cisco::DEFAULT_WEB_USER_AGENT,
        },
        fields,
    }
}

/// Saves a profile: in place of `replacing`, which keeps its id, or as a new
/// one, whose id comes from its name when it has none. The primary is the
/// only one. Returns the id.
pub fn put_profile(path: &Path, mut profile: Profile, replacing: Option<&str>) -> Result<String, EditError> {
    tidy(&mut profile);
    let mut set = store::load(path)?;
    match replacing {
        Some(id) => {
            profile.id = id.to_owned();
            let slot = set.profiles.iter_mut().find(|p| p.id == id).ok_or_else(|| EditError::NoProfile(id.into()))?;
            *slot = profile.clone();
        }
        None => {
            if profile.id.is_empty() {
                profile.id = unique_id(&set, &profile.name);
            } else if set.get(&profile.id).is_some() {
                return Err(Invalid { what: "id", reason: format!("{:?} is taken", profile.id) }.into());
            }
            set.profiles.push(profile.clone());
        }
    }
    if profile.primary {
        for p in set.profiles.iter_mut().filter(|p| p.id != profile.id) {
            p.primary = false;
        }
    }
    check_fields(&profile)?;
    set.validate()?;
    store::save(path, &set)?;
    Ok(profile.id)
}

pub fn remove_profile(path: &Path, id: &str) -> Result<(), EditError> {
    let mut set = store::load(path)?;
    let before = set.profiles.len();
    set.profiles.retain(|p| p.id != id);
    if set.profiles.len() == before {
        return Err(EditError::NoProfile(id.into()));
    }
    store::save(path, &set)?;
    Ok(())
}

/// Replaces the settings the profiles share.
pub fn put_settings(path: &Path, mut settings: Settings) -> Result<(), EditError> {
    settings.op_path = settings.op_path.map(|p| p.trim().to_owned()).filter(|p| !p.is_empty());
    if let Some(op) = &settings.op_path {
        if !op.starts_with('/') {
            return Err(Invalid { what: "op_path", reason: "not an absolute path".into() }.into());
        }
        validate::config_value("op_path", op)?;
    }
    let mut seen = Vec::new();
    settings.always_local_hosts.retain(|h| {
        let new = !seen.contains(h);
        seen.push(*h);
        new
    });
    let mut set = store::load(path)?;
    set.settings = settings;
    store::save(path, &set)?;
    Ok(())
}

/// What the settings window shows of a profile's item: never a value.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Check {
    pub title: String,
    /// The item's filled fields, by label.
    pub labels: Vec<String>,
    pub fields: Vec<FieldCheck>,
    pub routes: usize,
    pub excluded: usize,
    pub dns_servers: usize,
    pub dns_domains: usize,
    /// What would stop the connection, if anything.
    pub problem: Option<String>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct FieldCheck {
    pub name: &'static str,
    pub required: bool,
    /// The field it was read from, the alias or the name itself.
    pub found: Option<String>,
}

/// Reads the item of `profile`, which need not be saved yet: one call to
/// 1Password, which may ask for approval.
pub fn check(path: &Path, profile: &Profile) -> Result<Check, FetchError> {
    let mut profile = profile.clone();
    tidy(&mut profile);
    // the shared settings: where op is, the hosts kept local
    let set = store::load(path).unwrap_or_default();
    let item = onepassword::fetch(&set.settings, &profile.credential)?;
    Ok(check_item(&set, &profile, &item))
}

pub fn check_item(set: &ProfileSet, profile: &Profile, item: &Item) -> Check {
    let overridden = matches!(&profile.params, StackParams::OpenVpn { ovpn_file: Some(_) });
    let fields = connect::item_fields(profile.stack())
        .into_iter()
        .map(|f| {
            let found = profile
                .aliases
                .get(f.name)
                .filter(|alias| item.get(alias).is_some())
                .cloned()
                .or_else(|| item.get(f.name).map(|_| f.name.to_owned()));
            let required = f.required && !(f.name == "ovpn_file" && overridden);
            FieldCheck { name: f.name, required, found }
        })
        .collect();
    let routing = connect::routing(set, profile, item);
    let problem = match &profile.params {
        StackParams::Cisco { .. } => routing.as_ref().err().map(ToString::to_string),
        _ => connect::request(set, profile, item).err().map(|e| e.to_string()),
    };
    let count = |f: fn(&tunneldeck_core::apply::Routing) -> usize| routing.as_ref().map_or(0, f);
    Check {
        title: item.title.clone(),
        labels: item.filled_labels().into_iter().map(str::to_owned).collect(),
        fields,
        routes: count(|r| r.routes.len()),
        excluded: count(|r| r.exclude.len()),
        dns_servers: count(|r| r.dns_servers.len()),
        dns_domains: count(|r| r.dns_domains.len()),
        problem,
    }
}

/// What the form leaves blank means "not set".
fn tidy(profile: &mut Profile) {
    profile.name = profile.name.trim().to_owned();
    let CredentialRef::OnePassword { vault, item, account } = &mut profile.credential;
    *vault = vault.trim().to_owned();
    *item = item.trim().to_owned();
    *account = account.take().map(|a| a.trim().to_owned()).filter(|a| !a.is_empty());
    profile.aliases = std::mem::take(&mut profile.aliases)
        .into_iter()
        .map(|(k, v)| (k, v.trim().to_owned()))
        .filter(|(k, v)| !v.is_empty() && k != v)
        .collect();
    match &mut profile.params {
        StackParams::OpenVpn { ovpn_file } => {
            *ovpn_file = ovpn_file.take().map(|f| f.trim().to_owned()).filter(|f| !f.is_empty());
        }
        StackParams::Forti {} => {}
        StackParams::Ipsec { ike, esp } => {
            *ike = ike.trim().to_owned();
            *esp = esp.trim().to_owned();
        }
        StackParams::Cisco { server, usergroup, idp_hosts, .. } => {
            *server = server.trim().to_owned();
            *usergroup = usergroup.trim().to_owned();
            *idp_hosts = idp_hosts
                .iter()
                .flat_map(|h| h.split(|c: char| c.is_whitespace() || c == ','))
                .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
                .filter(|h| !h.is_empty())
                .collect();
        }
    }
}

/// Each field on its own, under the name the settings window gives it.
fn check_fields(profile: &Profile) -> Result<(), Invalid> {
    let named = |what: &'static str| move |e: Invalid| Invalid { what, reason: e.reason };
    if profile.name.is_empty() {
        return Err(Invalid { what: "name", reason: "empty".into() });
    }
    let CredentialRef::OnePassword { vault, item, account } = &profile.credential;
    for (what, value) in [("vault", Some(vault)), ("item", Some(item)), ("account", account.as_ref())] {
        if let Some(v) = value
            && (v.is_empty() || v.starts_with('-'))
        {
            return Err(Invalid { what, reason: format!("{v:?}") });
        }
    }
    match &profile.params {
        StackParams::OpenVpn { ovpn_file: Some(file) } => {
            validate::config_value("ovpn_file", file)?;
            if !(file.starts_with('/') || file.starts_with("~/")) {
                return Err(Invalid { what: "ovpn_file", reason: "not an absolute path".into() });
            }
        }
        StackParams::Ipsec { ike, esp } => {
            validate::proposals(ike).map_err(named("ike"))?;
            validate::proposals(esp).map_err(named("esp"))?;
        }
        StackParams::Cisco { server, idp_hosts, web_user_agent, .. } => {
            validate::host(server).map_err(named("server"))?;
            for h in idp_hosts {
                validate::domain(h).map_err(named("idp_hosts"))?;
            }
            if let Some(ua) = web_user_agent
                && (ua.len() > 512 || !ua.bytes().all(|b| (b' '..=b'~').contains(&b)))
            {
                return Err(Invalid { what: "web_user_agent", reason: format!("{ua:?}") });
            }
        }
        _ => {}
    }
    for (field, alias) in &profile.aliases {
        validate::config_value("aliases", alias).map_err(|e| Invalid { what: "aliases", reason: format!("{field}: {}", e.reason) })?;
    }
    // and what only the whole knows about
    profile.validate()
}

/// From the name: `Acme São Paulo` is `acme-sao-paulo`.
fn unique_id(set: &ProfileSet, name: &str) -> String {
    let mut base = String::new();
    for c in name.chars().flat_map(char::to_lowercase).map(plain) {
        if c.is_ascii_alphanumeric() {
            base.push(c);
        } else if !base.is_empty() && !base.ends_with('-') {
            base.push('-');
        }
    }
    base.truncate(56);
    let base = base.trim_end_matches('-');
    let base = if base.is_empty() { "vpn" } else { base };
    let mut id = base.to_owned();
    let mut n = 2;
    while set.get(&id).is_some() {
        id = format!("{base}-{n}");
        n += 1;
    }
    id
}

/// The letter without its accent, for the ones Western names use.
fn plain(c: char) -> char {
    match c {
        'á' | 'à' | 'â' | 'ã' | 'ä' | 'å' => 'a',
        'é' | 'è' | 'ê' | 'ë' => 'e',
        'í' | 'ì' | 'î' | 'ï' => 'i',
        'ó' | 'ò' | 'ô' | 'õ' | 'ö' | 'ø' => 'o',
        'ú' | 'ù' | 'û' | 'ü' => 'u',
        'ç' => 'c',
        'ñ' => 'n',
        'ý' | 'ÿ' => 'y',
        c => c,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("td-settings-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            Self(dir)
        }
        fn path(&self) -> PathBuf {
            self.0.join("profiles.json")
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn profile(json: &str) -> Profile {
        serde_json::from_str(json).unwrap()
    }

    fn forti(name: &str) -> Profile {
        profile(&format!(
            r#"{{"id": "", "name": "{name}", "stack": "forti",
                "credential": {{"source": "1password", "vault": " Work ", "item": "VPN", "account": ""}},
                "aliases": {{"port": " porta ", "host": "", "realm": "realm"}}}}"#
        ))
    }

    #[test]
    fn adds_edits_and_removes() {
        let dir = Dir::new("edit");
        let path = dir.path();
        assert_eq!(put_profile(&path, forti(" Acme São Paulo "), None).unwrap(), "acme-sao-paulo");
        assert_eq!(put_profile(&path, forti("Acme São Paulo"), None).unwrap(), "acme-sao-paulo-2");
        assert_eq!(put_profile(&path, forti("¿?"), None).unwrap(), "vpn");

        let set = store::load(&path).unwrap();
        let first = &set.profiles[0];
        assert_eq!(first.name, "Acme São Paulo");
        assert_eq!(first.credential, CredentialRef::OnePassword { vault: "Work".into(), item: "VPN".into(), account: None });
        // blank and same-name aliases mean none
        assert_eq!(first.aliases, BTreeMap::from([("port".to_owned(), "porta".to_owned())]));

        // in place, keeping its id whatever the form says
        let mut renamed = forti("Acme");
        renamed.id = "whatever".into();
        renamed.primary = true;
        assert_eq!(put_profile(&path, renamed, Some("acme-sao-paulo-2")).unwrap(), "acme-sao-paulo-2");
        let mut other = forti("Other");
        other.primary = true;
        let other = put_profile(&path, other, None).unwrap();
        let set = store::load(&path).unwrap();
        let ids: Vec<_> = set.profiles.iter().map(|p| (p.id.as_str(), p.name.as_str(), p.primary)).collect();
        assert_eq!(
            ids,
            [
                ("acme-sao-paulo", "Acme São Paulo", false),
                ("acme-sao-paulo-2", "Acme", false),
                ("vpn", "¿?", false),
                ("other", "Other", true),
            ]
        );

        remove_profile(&path, &other).unwrap();
        assert!(matches!(remove_profile(&path, &other), Err(EditError::NoProfile(_))));
        assert!(matches!(put_profile(&path, forti("X"), Some("nope")), Err(EditError::NoProfile(_))));
        let mut taken = forti("X");
        taken.id = "vpn".into();
        assert_eq!(put_profile(&path, taken, None).unwrap_err().field(), Some("id"));
        assert_eq!(store::load(&path).unwrap().profiles.len(), 3);
    }

    #[test]
    fn names_the_field_that_is_wrong() {
        let dir = Dir::new("fields");
        let path = dir.path();
        let field = |p: Profile| put_profile(&path, p, None).unwrap_err().field();
        assert_eq!(field(forti("  ")), Some("name"));
        let mut p = forti("A");
        p.credential = CredentialRef::OnePassword { vault: "-x".into(), item: "I".into(), account: None };
        assert_eq!(field(p), Some("vault"));
        let ipsec = |ike: &str, esp: &str| {
            profile(&format!(
                r#"{{"id": "", "name": "I", "stack": "ipsec", "ike": "{ike}", "esp": "{esp}",
                    "credential": {{"source": "1password", "vault": "W", "item": "I"}}}}"#
            ))
        };
        assert_eq!(field(ipsec("aes 256", "aes256")), Some("ike"));
        assert_eq!(field(ipsec("aes256", "")), Some("esp"));
        let cisco = |server: &str, group: &str, hosts: &str| {
            profile(&format!(
                r#"{{"id": "", "name": "C", "stack": "cisco", "server": "{server}", "usergroup": "{group}",
                    "idp_hosts": [{hosts}], "credential": {{"source": "1password", "vault": "W", "item": "C"}}}}"#
            ))
        };
        assert_eq!(field(cisco("https://vpn.example.com", "G", "")), Some("server"));
        assert_eq!(field(cisco("vpn.example.com", "a/b", "")), Some("usergroup"));
        assert_eq!(field(cisco("vpn.example.com", "G", r#""bad!host.example.com""#)), Some("idp_hosts"));
        let openvpn = |file: &str| {
            profile(&format!(
                r#"{{"id": "", "name": "O", "stack": "openvpn", "ovpn_file": "{file}",
                    "credential": {{"source": "1password", "vault": "W", "item": "O"}}}}"#
            ))
        };
        assert_eq!(field(openvpn("x.ovpn")), Some("ovpn_file"));
        assert!(store::load(&path).unwrap().profiles.is_empty());

        // a list of hosts is split, and blank means none
        put_profile(&path, cisco("vpn.example.com", "G", r#""Login.Example.com. sso.example.com", "  ""#), None).unwrap();
        put_profile(&path, openvpn("  "), None).unwrap();
        let set = store::load(&path).unwrap();
        assert!(matches!(&set.profiles[0].params,
            StackParams::Cisco { idp_hosts, .. } if idp_hosts == &["login.example.com", "sso.example.com"]));
        assert!(matches!(&set.profiles[1].params, StackParams::OpenVpn { ovpn_file: None }));
    }

    #[test]
    fn keeps_what_was_changed_elsewhere() {
        let dir = Dir::new("merge");
        let path = dir.path();
        let a = put_profile(&path, forti("A"), None).unwrap();
        let editable = editable(&path).unwrap();
        // by hand, while the window is open
        let mut set = store::load(&path).unwrap();
        set.profiles.push(Profile { id: "b".into(), name: "B".into(), ..set.profiles[0].clone() });
        store::save(&path, &set).unwrap();
        put_profile(&path, editable.profiles[0].clone(), Some(&a)).unwrap();
        put_settings(&path, Settings { always_local_hosts: vec!["192.0.2.53".parse().unwrap(); 2], op_path: Some(" ".into()) })
            .unwrap();
        let set = store::load(&path).unwrap();
        assert_eq!(set.profiles.len(), 2);
        assert_eq!(set.settings, Settings { always_local_hosts: vec!["192.0.2.53".parse().unwrap()], op_path: None });
        let relative = Settings { op_path: Some("op".into()), ..Default::default() };
        assert_eq!(put_settings(&path, relative).unwrap_err().field(), Some("op_path"));
    }

    #[test]
    fn lists_the_fields_for_the_window() {
        let dir = Dir::new("editable");
        let editable = editable(&dir.path()).unwrap();
        assert!(editable.profiles.is_empty());
        assert_eq!(editable.fields.len(), 4);
        assert_eq!(editable.defaults.idp_hosts, cisco::DEFAULT_IDP_HOSTS);
        let json = serde_json::to_value(&editable).unwrap();
        assert_eq!(json["fields"]["ipsec"][0], serde_json::json!({"name": "host", "required": true}));
        assert!(json["fields"]["cisco"].is_array());
    }

    #[test]
    fn checks_an_item_without_its_values() {
        let set = ProfileSet::default();
        let mut p = forti("Acme");
        p.id = "acme".into();
        tidy(&mut p);
        let item = Item::parse(
            r#"{"title": "VPN Acme", "fields": [
                {"id": "a", "label": "host", "value": "vpn.example.com"},
                {"id": "b", "label": "porta", "value": "10443"},
                {"id": "c", "label": "username", "value": "alice"},
                {"id": "d", "label": "routes", "value": "10.1.0.0/16 10.2.0.0/16"},
                {"id": "e", "label": "dns_domain", "value": "corp.example"},
                {"id": "f", "label": "notes", "value": ""}]}"#,
        )
        .unwrap();
        let check = check_item(&set, &p, &item);
        assert_eq!(check.title, "VPN Acme");
        assert_eq!(check.labels, ["host", "porta", "username", "routes", "dns_domain"]);
        let found: Vec<_> = check.fields.iter().map(|f| (f.name, f.required, f.found.as_deref())).collect();
        assert_eq!(
            found,
            [
                ("host", true, Some("host")),
                ("port", false, Some("porta")),
                ("username", true, Some("username")),
                ("password", true, None),
                ("realm", false, None),
                ("trusted_cert", false, None),
                ("routes", false, Some("routes")),
                ("routes_exclude", false, None),
                ("dns_servers", false, None),
                ("dns_domain", false, Some("dns_domain")),
            ]
        );
        assert_eq!((check.routes, check.excluded, check.dns_servers, check.dns_domains), (2, 0, 0, 1));
        assert_eq!(check.problem.as_deref(), Some(r#"the item has no "password" field"#));
        let json = serde_json::to_string(&check).unwrap();
        assert!(!json.contains("alice") && !json.contains("10443") && !json.contains("vpn.example.com"), "{json}");

        // an .ovpn named by the profile makes the item's optional
        let openvpn = profile(
            r#"{"id": "o", "name": "O", "stack": "openvpn", "ovpn_file": "/nonexistent/o.ovpn",
                "credential": {"source": "1password", "vault": "W", "item": "O"}}"#,
        );
        let check = check_item(&set, &openvpn, &item);
        assert!(!check.fields[0].required);
        assert!(check.problem.unwrap().starts_with("/nonexistent/o.ovpn: "));
    }
}
