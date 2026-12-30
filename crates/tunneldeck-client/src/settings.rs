//! What the app's settings window reads and changes: the profiles, the
//! settings they share, and a look at a profile's credentials.
//!
//! Each change reads `profiles.json` again and writes it back, so what was
//! changed elsewhere in the meantime, by hand or by `tunneldeckctl`, stays.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use tunneldeck_core::cisco;
use tunneldeck_core::onepassword::{Attachment, Item};
use tunneldeck_core::profile::{CredentialRef, Profile, ProfileSet, SECRET_FIELDS, Settings, Stack, StackParams};
use tunneldeck_core::secret::Secret;
use tunneldeck_core::validate::{self, Invalid};

use crate::connect::{self, ConnectError, ItemField};
use crate::credential::{self, CredentialError};
use crate::onepassword;
use crate::store::{self, StoreError};
use crate::vault::{self, VaultError};

#[derive(Debug, thiserror::Error)]
pub enum EditError {
    #[error(transparent)]
    Store(#[from] StoreError),
    /// `what` names the field, as the settings window knows it.
    #[error(transparent)]
    Invalid(#[from] Invalid),
    #[error("there is no profile {0:?}")]
    NoProfile(String),
    #[error(transparent)]
    Vault(#[from] VaultError),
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
    /// Whether the 1Password integration is on, set or not.
    pub onepassword_on: bool,
    pub secrets: Secrets,
}

/// Where the secrets of the profiles kept here are, and which of them are
/// kept: never a value.
#[derive(Debug, Serialize)]
pub struct Secrets {
    #[serde(flatten)]
    pub vault: vault::State,
    /// Profile id -> the fields kept for it.
    pub stored: BTreeMap<String, Vec<String>>,
    /// What kept them from being listed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Secrets {
    pub fn read(settings: &Settings) -> Self {
        let mut stored: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let found = vault::stored(settings);
        for name in found.as_ref().into_iter().flatten() {
            if let Some((profile, field)) = name.split_once('/') {
                stored.entry(profile.to_owned()).or_default().push(field.to_owned());
            }
        }
        Self { vault: vault::state(settings), stored, error: found.err().map(|e| e.to_string()) }
    }
}

#[derive(Serialize)]
pub struct Defaults {
    pub idp_hosts: Vec<String>,
    pub web_user_agent: &'static str,
}

pub fn editable(path: &Path) -> Result<Editable, StoreError> {
    let set = store::load(path)?;
    let secrets = Secrets::read(&set.settings);
    Ok(editable_of(set, path, onepassword::locate(&Settings::default()).as_deref(), secrets))
}

pub fn editable_of(set: ProfileSet, path: &Path, op_found: Option<&Path>, secrets: Secrets) -> Editable {
    let onepassword_on = set.onepassword_on();
    let fields = [Stack::OpenVpn, Stack::Forti, Stack::Ipsec, Stack::Cisco, Stack::SonicWall]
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
        onepassword_on,
        secrets,
    }
}

/// Saves a profile: in place of `replacing`, which keeps its id, or as a new
/// one, whose id comes from its name when it has none. The primary is the
/// only one. Returns the id.
pub fn put_profile(path: &Path, profile: Profile, replacing: Option<&str>) -> Result<String, EditError> {
    let configuration = match &profile.params {
        StackParams::OpenVpn { ovpn_file } => ovpn_file.clone(),
        _ => None,
    };
    let saved = save_profile(path, profile, replacing);
    if let (Err(_), Some(file)) = (&saved, configuration) {
        drop_unsaved_copy(path, file.trim(), &crate::ovpn::folder());
    }
    saved
}

/// A configuration copied in for a profile that was then refused belongs to
/// no one: it goes, unless a profile that is saved reads it.
fn drop_unsaved_copy(path: &Path, file: &str, folder: &Path) {
    let read_by_one = store::load(path).is_ok_and(|set| {
        set.profiles.iter().any(|p| matches!(&p.params, StackParams::OpenVpn { ovpn_file: Some(f) } if f == file))
    });
    if !read_by_one {
        crate::ovpn::forget_in(file, folder);
    }
}

fn save_profile(path: &Path, mut profile: Profile, replacing: Option<&str>) -> Result<String, EditError> {
    tidy(&mut profile);
    let mut set = store::load(path)?;
    let was_local = replacing.and_then(|id| set.get(id)).is_some_and(|p| matches!(p.credential, CredentialRef::Local { .. }));
    let file_of = |p: &Profile| match &p.params {
        StackParams::OpenVpn { ovpn_file } => ovpn_file.clone(),
        _ => None,
    };
    let read_before = replacing.and_then(|id| set.get(id)).and_then(file_of);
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
    check_local(&set, &profile)?;
    set.validate()?;
    store::save(path, &set)?;
    // what a removed profile left under this id, or what this one kept
    // before going to 1Password, is not its: a locked passwords file keeps
    // it until the next time
    if replacing.is_none() || (was_local && !matches!(profile.credential, CredentialRef::Local { .. })) {
        let _ = vault::forget(&set.settings, &profile.id);
    }
    // nor is the copy of a configuration that no profile reads any more
    if let Some(file) = read_before.filter(|f| !set.profiles.iter().any(|p| file_of(p).as_ref() == Some(f))) {
        crate::ovpn::forget(&file);
    }
    Ok(profile.id)
}

/// The secrets of a profile kept here: a value saves it, `None` removes it.
pub fn put_secrets(path: &Path, id: &str, secrets: BTreeMap<String, Option<Secret>>) -> Result<(), EditError> {
    let set = store::load(path)?;
    let profile = set.get(id).ok_or_else(|| EditError::NoProfile(id.into()))?;
    if !matches!(profile.credential, CredentialRef::Local { .. }) {
        return Err(Invalid { what: "credential", reason: "its credentials are not kept on this computer".into() }.into());
    }
    for (field, value) in &secrets {
        let Some(field) = SECRET_FIELDS.iter().find(|f| *f == field) else {
            return Err(Invalid { what: "fields", reason: format!("{field:?} is not a secret") }.into());
        };
        if let Some(v) = value {
            validate::config_value(field, v.expose())?;
        }
        vault::put(&set.settings, id, field, value.as_ref().filter(|v| !v.is_empty()))?;
    }
    Ok(())
}

/// The values of a profile kept here, tried as a connection would read them,
/// with stand-ins for the secrets: what is wrong is refused at once, by the
/// field's name.
fn check_local(set: &ProfileSet, profile: &Profile) -> Result<(), Invalid> {
    let CredentialRef::Local { fields } = &profile.credential else { return Ok(()) };
    let mut values: Vec<(String, Secret)> = fields.iter().map(|(k, v)| (k.clone(), Secret::new(v.clone()))).collect();
    values.extend(SECRET_FIELDS.iter().map(|f| ((*f).to_owned(), Secret::new("x"))));
    let item = Item::from_fields(profile.name.clone(), values);
    let tried = match &profile.params {
        StackParams::Cisco { .. } => connect::routing(set, profile, &item).map(drop),
        _ => connect::request(set, profile, &item).map(drop),
    };
    match tried {
        Ok(()) => Ok(()),
        Err(ConnectError::Missing(what)) => Err(Invalid { what, reason: "empty".into() }),
        Err(ConnectError::Field { field, reason }) => Err(Invalid { what: field, reason }),
        Err(ConnectError::Invalid(e)) => Err(e),
        Err(ConnectError::File { path, reason }) => Err(Invalid { what: "ovpn_file", reason: format!("{path}: {reason}") }),
        Err(e) => Err(Invalid { what: "fields", reason: e.to_string() }),
    }
}

pub fn remove_profile(path: &Path, id: &str) -> Result<(), EditError> {
    let mut set = store::load(path)?;
    let before = set.profiles.len();
    let file_of = |p: &Profile| match &p.params {
        StackParams::OpenVpn { ovpn_file } => ovpn_file.clone(),
        _ => None,
    };
    let configuration = set.get(id).and_then(file_of);
    set.profiles.retain(|p| p.id != id);
    if set.profiles.len() == before {
        return Err(EditError::NoProfile(id.into()));
    }
    store::save(path, &set)?;
    // the copy of a configuration it brought in, unless another reads it
    if let Some(file) = configuration.filter(|f| !set.profiles.iter().any(|p| file_of(p).as_ref() == Some(f))) {
        crate::ovpn::forget(&file);
    }
    // what it kept goes with it; a locked passwords file keeps it until a
    // profile with the same id saves its own
    let _ = vault::forget(&set.settings, id);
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
    /// The OpenVPN configurations attached to the item: a connection reads
    /// the only one.
    pub configurations: Vec<Attachment>,
    /// Why none of them can be the one, when the profile needs it: apart
    /// from `problem`, since storing a configuration settles it.
    pub configuration_problem: Option<String>,
    /// The path the item's `ovpn_file` field names, which was read before
    /// the configuration was kept in the item: where to look for the file
    /// to store. Not a secret, and no longer read.
    pub former_file: Option<String>,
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
pub fn check(path: &Path, profile: &Profile) -> Result<Check, CredentialError> {
    let mut profile = profile.clone();
    tidy(&mut profile);
    // the shared settings: where op is, the hosts kept local
    let set = store::load(path).unwrap_or_default();
    // what is attached is named by this call: nothing is read from it
    let item = credential::fetch_item(&set, &profile)?;
    Ok(check_item(&set, &profile, &item))
}

pub fn check_item(set: &ProfileSet, profile: &Profile, item: &Item) -> Check {
    let fields = connect::item_fields(profile.stack())
        .into_iter()
        .map(|f| {
            let found = profile
                .aliases
                .get(f.name)
                .filter(|alias| item.get(alias).is_some())
                .cloned()
                .or_else(|| item.get(f.name).map(|_| f.name.to_owned()));
            FieldCheck { name: f.name, required: f.required, found }
        })
        .collect();
    let routing = connect::routing(set, profile, item);
    let in_item = matches!(profile.credential, CredentialRef::OnePassword { .. });
    let problem = match &profile.params {
        StackParams::Cisco { .. } => routing.as_ref().err().map(ToString::to_string),
        // what is in the configuration is the service's to judge, and
        // whether it is there is said apart
        StackParams::OpenVpn { .. } if in_item => routing.as_ref().err().map(ToString::to_string),
        _ => connect::request(set, profile, item).err().map(|e| e.to_string()),
    };
    let configuration_problem = match &profile.params {
        StackParams::OpenVpn { .. } if in_item => item.configuration().err().map(|e| e.to_string()),
        _ => None,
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
        configurations: item.configurations().into_iter().cloned().collect(),
        configuration_problem,
        former_file: match &profile.params {
            StackParams::OpenVpn { .. } if in_item => item
                .resolve("ovpn_file", &profile.aliases)
                .map(|f| f.expose().trim().to_owned())
                .filter(|f| f.starts_with('/') || f.starts_with("~/")),
            _ => None,
        },
        problem,
    }
}

/// What the form leaves blank means "not set".
fn tidy(profile: &mut Profile) {
    profile.name = profile.name.trim().to_owned();
    match &mut profile.credential {
        CredentialRef::OnePassword { vault, item, account } => {
            *vault = vault.trim().to_owned();
            *item = item.trim().to_owned();
            *account = account.take().map(|a| a.trim().to_owned()).filter(|a| !a.is_empty());
        }
        CredentialRef::Local { fields } => {
            *fields = std::mem::take(fields)
                .into_iter()
                .map(|(k, v)| (k, v.trim().to_owned()))
                .filter(|(_, v)| !v.is_empty())
                .collect();
        }
    }
    profile.aliases = std::mem::take(&mut profile.aliases)
        .into_iter()
        .map(|(k, v)| (k, v.trim().to_owned()))
        .filter(|(k, v)| !v.is_empty() && k != v)
        .collect();
    match &mut profile.params {
        StackParams::OpenVpn { ovpn_file } => {
            *ovpn_file = ovpn_file.take().map(|f| f.trim().to_owned()).filter(|f| !f.is_empty());
            // with 1Password the configuration is the item's: no file is named
            if matches!(profile.credential, CredentialRef::OnePassword { .. }) {
                *ovpn_file = None;
            }
        }
        StackParams::Forti {} | StackParams::SonicWall {} => {}
        StackParams::Ipsec { ike, esp, .. } => {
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
    if let CredentialRef::OnePassword { vault, item, account } = &profile.credential {
        for (what, value) in [("vault", Some(vault)), ("item", Some(item)), ("account", account.as_ref())] {
            if let Some(v) = value
                && (v.is_empty() || v.starts_with('-'))
            {
                return Err(Invalid { what, reason: format!("{v:?}") });
            }
        }
    }
    match &profile.params {
        StackParams::OpenVpn { ovpn_file: Some(file) } => {
            validate::config_value("ovpn_file", file)?;
            if !(file.starts_with('/') || file.starts_with("~/")) {
                return Err(Invalid { what: "ovpn_file", reason: "not an absolute path".into() });
            }
        }
        StackParams::Ipsec { ike, esp, .. } => {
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

    /// What the app's assistant writes, kind by kind: read as a profile and
    /// saved, with the id made from the name.
    #[test]
    fn saves_what_the_assistant_writes() {
        let dir = Dir::new("assistant");
        let path = dir.path();
        // the copy of a configuration the assistant keeps
        fs::create_dir_all(&dir.0).unwrap();
        let config = dir.0.join("0123456789abcdef.ovpn");
        fs::write(&config, "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nauth-user-pass\n").unwrap();
        let kept = serde_json::to_string(config.to_str().unwrap()).unwrap();
        let written = [
            format!(
                r#"{{"id": "", "name": "Branch", "stack": "openvpn", "routing": "automatic", "ovpn_file": {kept},
                    "credential": {{"source": "local", "fields": {{"username": "ana"}}}}}}"#
            ),
            format!(
                r#"{{"id": "", "name": "Branch item", "stack": "openvpn", "routing": "automatic", "ovpn_file": {kept},
                    "credential": {{"source": "1password", "vault": "Work", "item": "VPN Branch"}}}}"#
            ),
            r#"{"id": "", "name": "Head", "stack": "forti", "routing": "all",
                "credential": {"source": "local", "fields": {"host": "vpn.example.com", "port": "10443",
                               "username": "ana"}}}"#
            .to_owned(),
            r#"{"id": "", "name": "Head item", "stack": "forti",
                "credential": {"source": "1password", "vault": "Work", "item": "VPN Head"}}"#
            .to_owned(),
            r#"{"id": "", "name": "Staff", "stack": "cisco", "server": "vpn.example.com", "usergroup": "STAFF",
                "routing": "automatic", "credential": {"source": "local", "fields": {"username": "ana@example.com"}}}"#
            .to_owned(),
            r#"{"id": "", "name": "Plant", "stack": "ipsec", "ike_version": 2, "ike": "aes256-sha256-modp2048",
                "esp": "aes256-sha256", "credential": {"source": "local", "fields": {"host": "vpn.example.com",
                               "username": "ana", "routes": "10.1.0.0/16", "subnet": "10.1.0.0/16"}}}"#
            .to_owned(),
            r#"{"id": "", "name": "Plant two", "stack": "ipsec", "ike_version": 2, "ike": "aes256-sha256-modp2048",
                "esp": "aes256-sha256", "routing": "automatic", "credential": {"source": "local",
                "fields": {"host": "vpn.example.com", "username": "ana", "subnet": "0.0.0.0/0"}}}"#
            .to_owned(),
        ];
        let ids: Vec<String> = written.iter().map(|json| put_profile(&path, profile(json), None).unwrap()).collect();
        assert_eq!(ids, ["branch", "branch-item", "head", "head-item", "staff", "plant", "plant-two"]);
        // without the id it is not a profile at all, which is what the app was told
        let bare = r#"{"name": "Bare", "stack": "forti", "credential": {"source": "local"}}"#;
        assert!(serde_json::from_str::<Profile>(bare).unwrap_err().to_string().contains("missing field `id`"));
    }

    #[test]
    fn a_refused_profile_does_not_leave_its_configuration_behind() {
        let dir = Dir::new("unsaved");
        let path = dir.path();
        let folder = dir.0.join("ovpn");
        fs::create_dir_all(&folder).unwrap();
        let copy = |name: &str| {
            let file = folder.join(name);
            fs::write(&file, "client\ndev tun\nproto udp\nremote vpn.example.com 1194\n").unwrap();
            file
        };
        let (kept, loose) = (copy("0123456789abcdef.ovpn"), copy("fedcba9876543210.ovpn"));
        let openvpn = |name: &str, file: &Path| {
            profile(&format!(
                r#"{{"id": "", "name": "{name}", "stack": "openvpn", "ovpn_file": {},
                    "credential": {{"source": "local", "fields": {{}}}}}}"#,
                serde_json::to_string(file.to_str().unwrap()).unwrap()
            ))
        };
        put_profile(&path, openvpn("Branch", &kept), None).unwrap();

        // one that a saved profile reads stays, whatever was refused with it
        drop_unsaved_copy(&path, kept.to_str().unwrap(), &folder);
        assert!(kept.exists());
        // one that no profile reads goes
        drop_unsaved_copy(&path, loose.to_str().unwrap(), &folder);
        assert!(!loose.exists());
        // and a file of the person's own, anywhere else, is never touched
        let theirs = dir.0.join("theirs.ovpn");
        fs::write(&theirs, "client\n").unwrap();
        drop_unsaved_copy(&path, theirs.to_str().unwrap(), &folder);
        assert!(theirs.exists());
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
        // a file is named by a profile kept here, and only by one
        let mut kept_here = openvpn("x.ovpn");
        kept_here.credential = CredentialRef::Local { fields: BTreeMap::new() };
        assert_eq!(field(kept_here), Some("ovpn_file"));
        assert!(store::load(&path).unwrap().profiles.is_empty());

        // a list of hosts is split, and blank means none
        put_profile(&path, cisco("vpn.example.com", "G", r#""Login.Example.com. sso.example.com", "  ""#), None).unwrap();
        put_profile(&path, openvpn("/vpn/x.ovpn"), None).unwrap();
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
        put_settings(&path, Settings { always_local_hosts: vec!["192.0.2.53".parse().unwrap(); 2], op_path: Some(" ".into()), ..Default::default() })
            .unwrap();
        let set = store::load(&path).unwrap();
        assert_eq!(set.profiles.len(), 2);
        assert_eq!(set.settings, Settings { always_local_hosts: vec!["192.0.2.53".parse().unwrap()], op_path: None, ..Default::default() });
        let relative = Settings { op_path: Some("op".into()), ..Default::default() };
        assert_eq!(put_settings(&path, relative).unwrap_err().field(), Some("op_path"));
    }

    fn local(name: &str, fields: &str) -> Profile {
        profile(&format!(
            r#"{{"id": "", "name": "{name}", "stack": "forti",
                "credential": {{"source": "local", "fields": {fields}}}}}"#
        ))
    }

    #[test]
    fn keeps_a_profile_and_its_secrets_here() {
        let dir = Dir::new("local");
        let path = dir.path();
        let vault = dir.0.join("secrets.json");
        vault::TEST_FILE.set(Some(vault.clone()));

        // what a connection needs is checked at once, by the field's name
        let refused = |p: Profile| put_profile(&path, p, None).unwrap_err().field();
        assert_eq!(refused(local("Depot", r#"{"username": "bob"}"#)), Some("host"));
        assert_eq!(refused(local("Depot", r#"{"host": "vpn.example.com"}"#)), Some("username"));
        assert_eq!(refused(local("Depot", r#"{"host": "vpn.example.com", "username": "bob", "port": "x"}"#)), Some("port"));
        assert_eq!(refused(local("Depot", r#"{"host": "a", "username": "b", "password": "s3cret"}"#)), Some("fields"));
        // the password is not one of them: it is kept apart
        let id = put_profile(&path, local("Depot", r#"{"host": " vpn.example.com ", "username": "bob", "realm": " "}"#), None)
            .unwrap();
        let saved = store::load(&path).unwrap();
        let CredentialRef::Local { fields } = &saved.get(&id).unwrap().credential else { panic!() };
        assert_eq!(fields.len(), 2, "trimmed, and the empty one gone");

        // its secrets need the passwords file
        let secrets = |pairs: &[(&str, Option<&str>)]| {
            pairs.iter().map(|(k, v)| ((*k).to_owned(), v.map(Secret::new))).collect::<BTreeMap<_, _>>()
        };
        assert!(matches!(put_secrets(&path, &id, secrets(&[("password", Some("s3cret"))])), Err(EditError::Vault(VaultError::NoFile))));
        vault::file::create(&vault, &Secret::new("correct horse")).unwrap();
        put_secrets(&path, &id, secrets(&[("password", Some("s3cret"))])).unwrap();
        assert!(put_secrets(&path, &id, secrets(&[("username", Some("x"))])).is_err());
        assert!(put_secrets(&path, "nobody", secrets(&[("password", Some("x"))])).is_err());
        assert!(put_secrets(&path, &id, secrets(&[("password", Some("a\nb"))])).is_err());
        let shown = editable(&path).unwrap();
        assert_eq!(shown.secrets.stored[&id], ["password"]);
        assert!(!shown.onepassword_on);
        let json = serde_json::to_value(&shown).unwrap();
        assert_eq!(json["secrets"]["kind"], "file");
        assert_eq!(json["secrets"]["file"], "open");

        // to 1Password: what was kept here goes
        let mut p = forti("Depot");
        p.id = id.clone();
        put_profile(&path, p, Some(&id)).unwrap();
        assert!(editable(&path).unwrap().secrets.stored.is_empty());
        put_profile(&path, local("Depot", r#"{"host": "a", "username": "b"}"#), Some(&id)).unwrap();
        put_secrets(&path, &id, secrets(&[("password", Some("s3cret")), ("psk", Some(""))])).unwrap();
        // and when it is removed
        remove_profile(&path, &id).unwrap();
        assert!(editable(&path).unwrap().secrets.stored.is_empty());
        assert!(matches!(put_secrets(&path, &id, secrets(&[])), Err(EditError::NoProfile(_))));
        // a profile on 1Password has none
        let other = put_profile(&path, forti("Acme"), None).unwrap();
        assert!(put_secrets(&path, &other, secrets(&[("password", Some("x"))])).is_err());
        vault::TEST_FILE.set(None);
    }

    #[test]
    fn lists_the_fields_for_the_window() {
        let dir = Dir::new("editable");
        let editable = editable(&dir.path()).unwrap();
        assert!(editable.profiles.is_empty());
        assert_eq!(editable.fields.len(), 5);
        assert_eq!(editable.defaults.idp_hosts, cisco::DEFAULT_IDP_HOSTS);
        let json = serde_json::to_value(&editable).unwrap();
        assert_eq!(json["fields"]["ipsec"][0], serde_json::json!({"name": "host", "required": true}));
        assert!(json["fields"]["cisco"].is_array());
        assert_eq!(json["fields"]["sonicwall"][4], serde_json::json!({"name": "domain", "required": true}));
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

        // OpenVPN: the configuration is the one attached, and a file the
        // profile once named is not read
        let openvpn = profile(
            r#"{"id": "o", "name": "O", "stack": "openvpn", "ovpn_file": "/nonexistent/o.ovpn",
                "credential": {"source": "1password", "vault": "W", "item": "O"}}"#,
        );
        let check = check_item(&set, &openvpn, &item);
        assert!(check.fields.iter().all(|f| f.name != "ovpn_file"));
        assert!(check.configurations.is_empty());
        assert!(check.configuration_problem.unwrap().contains("no OpenVPN configuration attached"));
        assert_eq!(check.problem, None);
        let attached = |files: &str| {
            Item::parse(&format!(
                r#"{{"id": "itemid01", "title": "O", "vault": {{"id": "vaultid1"}},
                    "fields": [{{"id": "routes", "label": "routes", "value": "10.0.0.0/33"}}], "files": [{files}]}}"#
            ))
            .unwrap()
        };
        let file = |name: &str| format!(r#"{{"id": "fileid01", "name": "{name}", "size": 9000}}"#);
        // attached, and what else is wrong is still told
        let check = check_item(&set, &openvpn, &attached(&file("branch.ovpn")));
        let one = Attachment { id: "fileid01".into(), name: "branch.ovpn".into(), size: 9000 };
        assert_eq!(check.configurations, [one]);
        assert_eq!(check.configuration_problem, None);
        assert_eq!(check.former_file, None);
        assert!(check.problem.unwrap().contains("routes"));
        // where the file was, when the item still says
        let former = Item::from_fields("O", [("ovpn_file".to_owned(), Secret::new(" ~/vpn/o.ovpn "))]);
        assert_eq!(check_item(&set, &openvpn, &former).former_file.as_deref(), Some("~/vpn/o.ovpn"));
        let check = check_item(&set, &openvpn, &attached(&format!("{}, {}", file("a.ovpn"), file("b.ovpn"))));
        assert_eq!(check.configurations.len(), 2);
        assert!(check.configuration_problem.unwrap().contains("a.ovpn, b.ovpn"));
    }
}
