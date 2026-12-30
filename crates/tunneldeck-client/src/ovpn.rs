//! Taking in the `.ovpn` someone was handed: what it is, said without a
//! word of OpenVPN's, and a copy of it that TunnelDeck keeps.
//!
//! The file is read as the user, here, and nothing in it is trusted: the
//! copy is still checked and rewritten by the service's rules each time it
//! connects ([`tunneldeck_core::openvpn::config`]). Those rules read no file,
//! so the certificates and keys a configuration names are put inline in the
//! copy, when they sit in the configuration's own folder: nothing it names
//! elsewhere is read.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Serialize;
use tunneldeck_core::openvpn::config::{self, DropReason, MAX_CONFIG};

use tunneldeck_core::profile::{CredentialRef, Profile, ProfileSet, Stack};

use crate::credential::{self, CredentialError};
use crate::onepassword::{self, FetchError};
use crate::{paths, store};

/// A certificate or a key is a few KiB.
const MAX_FILE: u64 = 64 * 1024;
/// The directives that name a file openvpn can take inline instead.
const FILES: [&str; 8] = ["ca", "cert", "key", "extra-certs", "tls-auth", "tls-crypt", "tls-crypt-v2", "crl-verify"];

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Inspected {
    /// A name for the connection: the file's.
    pub name: String,
    /// The first server it goes to.
    pub server: Option<String>,
    /// Whether the server wants a user name and a password.
    pub needs_auth: bool,
    /// It has routes or DNS of its own, which are not followed from a file.
    pub has_routing: bool,
    /// It carries a user name and a password, which are not taken from it.
    pub has_credentials: bool,
    /// The files it named that were put inline.
    pub embedded: Vec<String>,
    /// The files it names that are not in its folder.
    pub missing: Vec<String>,
    /// Why it would not connect, in the service's words.
    pub problem: Option<String>,
    /// The configuration with its files inline.
    #[serde(skip)]
    pub text: String,
}

/// Reads a configuration and the files beside it. An error is a file that
/// cannot be read at all; one that would not connect has a `problem`.
pub fn inspect(path: &Path) -> Result<Inspected, String> {
    let text = read(path, MAX_CONFIG as u64).ok_or_else(|| format!("{} could not be read", path.display()))?;
    let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    Ok(inspect_text(&text, path.parent(), &stem))
}

pub fn inspect_text(text: &str, folder: Option<&Path>, stem: &str) -> Inspected {
    let mut out = Inspected::default();
    let mut block: Option<String> = None;
    // the last line ends the file: what follows it is not one more
    let body = text.strip_suffix('\n').unwrap_or(text);
    for raw in body.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)) {
        let line = raw.trim();
        if let Some(close) = &block {
            if line == close {
                block = None;
            }
            out.text.push_str(raw);
            out.text.push('\n');
            continue;
        }
        if let Some(tag) = line.strip_prefix('<').and_then(|l| l.strip_suffix('>'))
            && !tag.starts_with('/')
        {
            block = Some(format!("</{tag}>"));
            out.text.push_str(raw);
            out.text.push('\n');
            continue;
        }
        let words = config::tokens(raw).unwrap_or_default();
        let inlined = match words.split_first() {
            Some((name, [file, rest @ ..])) if FILES.contains(&name.as_str()) && file != "[inline]" => {
                match beside(folder, file) {
                    Some(content) => {
                        out.embedded.push(file.clone());
                        let mut block = format!("<{name}>\n{}\n</{name}>\n", content.trim_end());
                        // tls-auth's second word says which side this is
                        if let (true, [direction]) = (name == "tls-auth", rest) {
                            block.push_str(&format!("key-direction {direction}\n"));
                        }
                        Some(block)
                    }
                    None => {
                        out.missing.push(file.clone());
                        None
                    }
                }
            }
            Some((name, [host, ..])) if name == "remote" && out.server.is_none() => {
                out.server = Some(host.clone());
                None
            }
            _ => None,
        };
        match inlined {
            Some(block) => out.text.push_str(&block),
            None => {
                out.text.push_str(raw);
                out.text.push('\n');
            }
        }
    }
    match config::sanitize(&out.text) {
        Ok(clean) => {
            out.needs_auth = clean.needs_auth;
            out.has_routing = clean.dropped.iter().any(|d| d.reason == DropReason::Routing);
            out.has_credentials = clean.dropped.iter().any(|d| d.reason == DropReason::Credentials);
        }
        Err(e) => out.problem = Some(e.to_string()),
    }
    let stem = stem.trim();
    // "client.ovpn" says nothing: the server does
    let plain = ["client", "config", "openvpn", "vpn", ""].contains(&stem.to_lowercase().as_str());
    out.name = match (&out.server, plain) {
        (Some(server), true) => server.clone(),
        _ => stem.chars().filter(|c| !c.is_control()).take(60).collect(),
    };
    out
}

/// A file a configuration names, when it is in the configuration's folder
/// (or below it) and is text.
fn beside(folder: Option<&Path>, name: &str) -> Option<String> {
    let relative = Path::new(name);
    let inside = relative.components().all(|c| matches!(c, std::path::Component::Normal(_)));
    if !inside {
        return None;
    }
    let content = read(&folder?.join(relative), MAX_FILE)?;
    content.bytes().all(|b| b == b'\t' || b == b'\n' || b == b'\r' || (b' '..=b'~').contains(&b)).then_some(content)
}

fn read(path: &Path, max: u64) -> Option<String> {
    let mut text = String::new();
    fs::File::open(path).ok()?.take(max + 1).read_to_string(&mut text).ok()?;
    (text.len() as u64 <= max).then_some(text)
}

pub fn folder() -> PathBuf {
    paths::data_dir().join("ovpn")
}

/// Keeps a copy of the configuration, with its files inline, where the
/// profile will read it from: the one in Downloads may go any day. Returns
/// the copy's path.
pub fn adopt(path: &Path) -> Result<PathBuf, String> {
    adopt_into(path, &folder())
}

pub fn adopt_into(path: &Path, folder: &Path) -> Result<PathBuf, String> {
    let inspected = inspect(path)?;
    if let Some(problem) = inspected.problem {
        return Err(problem);
    }
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|e| e.to_string())?;
    let name: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let copy = folder.join(format!("{name}.ovpn"));
    fs::create_dir_all(folder).map_err(|e| e.to_string())?;
    store::write_private(&copy, inspected.text.as_bytes()).map_err(|e| e.to_string())?;
    Ok(copy)
}

/// What [`store`] put in the item.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Stored {
    /// The attachment's name.
    pub name: String,
    pub size: u64,
    /// The files the configuration named that went inline with it.
    pub embedded: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("{0} does not read its credentials from 1Password, or is not an OpenVPN connection")]
    NotAnItem(String),
    #[error("{0}")]
    File(String),
    #[error("the configuration names files that are not in its folder ({0}): put them beside it")]
    Missing(String),
    #[error(transparent)]
    Credential(#[from] CredentialError),
    #[error(transparent)]
    Fetch(#[from] FetchError),
    #[error("1Password took the configuration, and the item now shows something else: {0}")]
    NotThere(String),
}

/// Attaches the configuration in `path` to the profile's 1Password item,
/// with the files beside it inline, in place of the one the item had: the
/// only time TunnelDeck writes to 1Password, and only when asked. Two calls,
/// each of which may ask for approval: one reads what the item has, the other
/// changes it.
///
/// 1Password attaches files, not text: what goes is written to a folder of
/// its own, private, for the seconds the call takes, and removed whatever
/// comes of it.
pub fn store(set: &ProfileSet, profile: &Profile, path: &Path) -> Result<Stored, StoreError> {
    store_through(set, profile, path, &folder())
}

pub fn store_through(set: &ProfileSet, profile: &Profile, path: &Path, folder: &Path) -> Result<Stored, StoreError> {
    let item = matches!(profile.credential, CredentialRef::OnePassword { .. });
    if !(item && profile.stack() == Stack::OpenVpn) {
        return Err(StoreError::NotAnItem(profile.name.clone()));
    }
    let inspected = inspect(path).map_err(StoreError::File)?;
    // said first: the service's words for it would be about a file it never reads
    if !inspected.missing.is_empty() {
        return Err(StoreError::Missing(inspected.missing.join(", ")));
    }
    if let Some(problem) = inspected.problem {
        return Err(StoreError::File(problem));
    }
    let name = attachment_name(path);
    // before anything is written: 1Password may be off, or the item gone
    let before = credential::fetch_item(set, profile)?;
    let outbox = Outbox::new(folder).map_err(|e| StoreError::File(e.to_string()))?;
    let file = outbox.0.join(&name);
    store::write_private(&file, inspected.text.as_bytes()).map_err(|e| StoreError::File(e.to_string()))?;
    let after = onepassword::attach(&set.settings, &profile.credential, &file, &before.configurations())?;
    drop(outbox);
    let size = inspected.text.len() as u64;
    match after.configuration() {
        Ok(kept) if kept.size == size => Ok(Stored { name: kept.name.clone(), size, embedded: inspected.embedded }),
        Ok(kept) => Err(StoreError::NotThere(format!("{} with {} bytes, not {size}", kept.name, kept.size))),
        Err(e) => Err(StoreError::NotThere(e.to_string())),
    }
}

/// The attachment is named as the file was, in letters that mean nothing to
/// a command line; a connection reads it whatever its name.
fn attachment_name(path: &Path) -> String {
    let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let kept = |c: char| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' };
    let plain: String = stem.chars().map(kept).take(60).collect();
    let plain = plain.trim_matches('-');
    format!("{}.ovpn", if plain.is_empty() { "tunneldeck" } else { plain })
}

/// A folder for what is on its way to 1Password, gone with this.
struct Outbox(PathBuf);

impl Outbox {
    fn new(folder: &Path) -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;

        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(std::io::Error::other)?;
        let name: String = random.iter().map(|b| format!("{b:02x}")).collect();
        fs::create_dir_all(folder)?;
        let path = folder.join(format!("outbox-{name}"));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Outbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Removes a copy made by [`adopt`], and nothing else: a profile may read
/// its configuration from anywhere.
pub fn forget(file: &str) {
    forget_in(file, &folder());
}

pub fn forget_in(file: &str, folder: &Path) {
    let path = Path::new(file);
    if path.parent() == Some(folder) && path.extension().is_some_and(|e| e == "ovpn") {
        let _ = fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    const CERT: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    const STATIC: &str = "-----BEGIN OpenVPN Static key V1-----\n0123\n-----END OpenVPN Static key V1-----\n";

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tunneldeck-ovpn-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn says_what_a_configuration_is() {
        let text = format!(
            "client\ndev tun\nremote vpn.example.com 1194 udp\nremote other.example.com\nauth-user-pass\n\
             route 10.1.0.0 255.255.0.0\n<ca>\n{CERT}</ca>\n"
        );
        let text = text.as_str();
        let i = inspect_text(text, None, "Acme Office");
        assert_eq!(i.name, "Acme Office");
        assert_eq!(i.server.as_deref(), Some("vpn.example.com"));
        assert!(i.needs_auth && i.has_routing && !i.has_credentials);
        assert_eq!((i.problem, i.embedded.len(), i.missing.len()), (None, 0, 0));
        assert_eq!(i.text, text);
        // a file's name that says nothing gives way to the server's
        assert_eq!(inspect_text(text, None, "client").name, "vpn.example.com");
        // credentials in the file are noticed, and never taken
        let with = format!("{text}<auth-user-pass>\nana\nhunter2\n</auth-user-pass>\n");
        assert!(inspect_text(&with, None, "x").has_credentials);
        // what would not connect says why, by the service's own rules
        let bad = inspect_text("client\ndev tun\nremote vpn.example.com\nup /bin/sh\n", None, "x");
        assert_eq!(bad.problem.as_deref(), Some("line 4: up is not allowed: it runs other programs or code"));
        assert!(inspect_text("hello", None, "x").problem.is_some());
    }

    #[test]
    fn puts_the_files_beside_it_inline() {
        let dir = scratch("inline");
        fs::create_dir_all(dir.join("keys")).unwrap();
        fs::write(dir.join("ca.crt"), CERT).unwrap();
        fs::write(dir.join("keys/ta.key"), STATIC).unwrap();
        fs::write(dir.join("binary.crt"), [0u8, 159, 146, 150]).unwrap();
        let text = "client\ndev tun\nremote vpn.example.com\nca ca.crt\ntls-auth keys/ta.key 1\n";
        fs::write(dir.join("office.ovpn"), text).unwrap();
        let i = inspect(&dir.join("office.ovpn")).unwrap();
        assert_eq!(i.problem, None);
        assert_eq!(i.embedded, ["ca.crt", "keys/ta.key"]);
        assert!(i.text.contains(&format!("<ca>\n{CERT}</ca>\n")));
        assert!(i.text.contains("</tls-auth>\nkey-direction 1\n") && !i.text.contains("ta.key"));

        // nothing outside its folder is read, and what is not there is told
        for file in ["/etc/hosts", "../ca.crt", "gone.crt", "binary.crt"] {
            let i = inspect_text(&format!("client\ndev tun\nremote vpn.example.com\nca {file}\n"), Some(&dir), "x");
            assert_eq!((i.missing, i.embedded.len()), (vec![file.to_owned()], 0));
            assert!(i.problem.is_some());
        }
        // and what is inline already stays as it is
        let inline = format!("client\ndev tun\nremote vpn.example.com\n<ca>\n{CERT}</ca>\n");
        assert_eq!(inspect_text(&inline, Some(&dir), "x").text, inline);

        let kept = dir.join("kept");
        let copy = adopt_into(&dir.join("office.ovpn"), &kept).unwrap();
        assert_eq!(fs::read_to_string(&copy).unwrap(), i.text);
        assert_eq!(fs::metadata(&copy).unwrap().permissions().mode() & 0o777, 0o600);
        // only its own copies are removed
        forget_in(&dir.join("office.ovpn").to_string_lossy(), &kept);
        assert!(dir.join("office.ovpn").exists());
        forget_in(&copy.to_string_lossy(), &kept);
        assert!(!copy.exists());
        fs::write(dir.join("bad.ovpn"), "hello").unwrap();
        assert!(adopt_into(&dir.join("bad.ovpn"), &kept).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A stand-in for `op`, in a folder of its own: it writes down what it
    /// was called with and what it was handed, and answers as 1Password
    /// does. Nothing here reaches 1Password.
    fn fake_op(dir: &Path, attached: &[&str]) -> ProfileSet {
        let files: Vec<String> = attached
            .iter()
            .map(|name| format!(r#"{{"id": "fileid01", "name": "{name}", "size": 40}}"#))
            .collect();
        let item = r#""id": "itemid01", "title": "VPN", "vault": {"id": "vaultid1"}"#;
        fs::write(dir.join("before.json"), format!(r#"{{{item}, "files": [{}]}}"#, files.join(","))).unwrap();
        let script = format!(
            r#"#!/bin/sh
dir=$(dirname "$0")
echo "$*" >> "$dir/calls"
case "$1 $2" in
"item get") cat "$dir/before.json" ;;
"item edit")
    [ -e "$dir/refuse" ] && {{ echo "[ERROR] no" >&2; exit 1; }}
    for a in "$@"; do case "$a" in "[file]="*) f=${{a#"[file]="}} ;; esac; done
    cp "$f" "$dir/sent"
    ls -ld "$f" "$(dirname "$f")" | cut -c1-10 > "$dir/modes"
    printf '{{{item}, "files": [{{"id": "fileid01", "name": "%s", "size": %s}}]}}' \
        "$(basename "$f")" "$(($(wc -c < "$f")))" ;;
"read --no-newline") printf 'client\ndev tun\nremote vpn.example.com 1194\n' ;;
esac
"#
        );
        let op = dir.join("op");
        fs::write(&op, script).unwrap();
        fs::set_permissions(&op, fs::Permissions::from_mode(0o700)).unwrap();
        serde_json::from_str(&format!(
            r#"{{"version": 1, "settings": {{"op_path": {}}}, "profiles": [
                {{"id": "branch", "name": "Branch", "stack": "openvpn",
                  "credential": {{"source": "1password", "vault": "Work", "item": "VPN Branch"}}}},
                {{"id": "head", "name": "Head", "stack": "forti",
                  "credential": {{"source": "1password", "vault": "Work", "item": "VPN Head"}}}}]}}"#,
            serde_json::to_string(op.to_str().unwrap()).unwrap()
        ))
        .unwrap()
    }

    fn calls(dir: &Path) -> Vec<String> {
        fs::read_to_string(dir.join("calls")).unwrap_or_default().lines().map(str::to_owned).collect()
    }

    #[test]
    fn stores_the_configuration_in_the_item_and_leaves_nothing_behind() {
        let dir = scratch("store");
        let set = fake_op(&dir, &["old.site.ovpn", "notes.txt"]);
        let theirs = dir.join("theirs");
        fs::create_dir_all(&theirs).unwrap();
        fs::write(theirs.join("ca.crt"), CERT).unwrap();
        let config = theirs.join("Branch (new).ovpn");
        fs::write(&config, "client\ndev tun\nremote vpn.example.com 1194\nca ca.crt\n").unwrap();
        let folder = dir.join("ovpn");

        let stored = store_through(&set, &set.profiles[0], &config, &folder).unwrap();
        let sent = fs::read_to_string(dir.join("sent")).unwrap();
        assert_eq!(sent, format!("client\ndev tun\nremote vpn.example.com 1194\n<ca>\n{}</ca>\n", CERT));
        let (name, size) = ("Branch--new.ovpn".to_owned(), sent.len() as u64);
        assert_eq!(stored, Stored { name, size, embedded: vec!["ca.crt".into()] });
        // private while it was there, and gone
        assert_eq!(fs::read_to_string(dir.join("modes")).unwrap(), "drwx------\n-rw-------\n");
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);
        // one call to see what the item has, one to change it: the old
        // configuration goes, what is not one stays
        let calls = calls(&dir);
        assert_eq!(calls.len(), 2, "{calls:?}");
        assert_eq!(calls[0], "item get VPN Branch --vault Work --format json");
        let start = r"item edit VPN Branch --vault Work --format json old\.site\.ovpn[delete] ";
        let edit = calls[1].strip_prefix(start).unwrap();
        assert!(edit.starts_with("[file]=") && edit.ends_with("/Branch--new.ovpn"), "{edit}");
        assert!(!calls[1].contains("notes"));

        // refused by 1Password: told, and still nothing left
        fs::write(dir.join("refuse"), "").unwrap();
        let refused = store_through(&set, &set.profiles[0], &config, &folder).unwrap_err();
        assert!(matches!(&refused, StoreError::Fetch(FetchError::Failed(e)) if e.contains("no")), "{refused}");
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn stores_nothing_that_would_not_connect() {
        let dir = scratch("store-refused");
        let set = fake_op(&dir, &[]);
        let folder = dir.join("ovpn");
        let config = dir.join("branch.ovpn");
        // a file it names is not beside it
        fs::write(&config, "client\ndev tun\nremote vpn.example.com 1194\nca ca.crt\n").unwrap();
        let missing = store_through(&set, &set.profiles[0], &config, &folder).unwrap_err();
        assert!(matches!(&missing, StoreError::Missing(files) if files == "ca.crt"), "{missing}");
        // the service would refuse it
        fs::write(&config, "client\ndev tun\nremote vpn.example.com 1194\nup /bin/sh\n").unwrap();
        assert!(matches!(store_through(&set, &set.profiles[0], &config, &folder), Err(StoreError::File(_))));
        // not an OpenVPN connection
        fs::write(&config, "client\ndev tun\nremote vpn.example.com 1194\n").unwrap();
        assert!(matches!(store_through(&set, &set.profiles[1], &config, &folder), Err(StoreError::NotAnItem(_))));
        // 1Password heard of none of it
        assert!(calls(&dir).is_empty());
        assert!(!folder.exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_connection_reads_what_is_attached() {
        let dir = scratch("read");
        let set = fake_op(&dir, &["branch.ovpn"]);
        let item = credential::fetch(&set, &set.profiles[0]).unwrap();
        assert_eq!(item.config().unwrap().expose(), "client\ndev tun\nremote vpn.example.com 1194\n");
        let reference = "op://vaultid1/itemid01/fileid01";
        let read = format!("read --no-newline {reference}");
        assert_eq!(calls(&dir), ["item get VPN Branch --vault Work --format json".to_owned(), read]);
        // looking at the item for the settings reads nothing from it
        assert!(credential::fetch_item(&set, &set.profiles[0]).unwrap().config().is_none());
        assert_eq!(calls(&dir).len(), 3);
        // another kind of connection has no configuration to read
        fs::remove_file(dir.join("calls")).unwrap();
        assert!(credential::fetch(&set, &set.profiles[1]).unwrap().config().is_none());
        assert_eq!(calls(&dir).len(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }
}
