//! A file of TunnelDeck's own for the secrets, for a Linux without a
//! keyring: encrypted with XChaCha20-Poly1305, under a key Argon2id derives
//! from a master password. The key stays in this process's memory once the
//! file is open, until [`lock`] or the end of the process; the master
//! password itself is never kept.
//!
//! The names of the entries (`<profile>/<field>`) are in the clear, so that
//! the app knows what is kept while the file is locked, but authenticated:
//! changed, the file no longer opens.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use tunneldeck_core::secret::Secret;
use zeroize::Zeroizing;

use super::VaultError;

const VERSION: u32 = 1;
/// 64 MiB and 3 passes: a fraction of a second here, as costly for each
/// guess elsewhere.
const M_COST: u32 = 64 * 1024;
const T_COST: u32 = 3;
const MIN_PASSWORD: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Missing,
    Locked,
    Open,
}

/// What is authenticated along with the entries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Header {
    version: u32,
    kdf: Kdf,
    names: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Kdf {
    name: String,
    m: u32,
    t: u32,
    p: u32,
    salt: String,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    #[serde(flatten)]
    header: Header,
    nonce: String,
    data: String,
}

/// Open files, by path, with the key and the salt it came from.
static OPEN: Mutex<Option<HashMap<PathBuf, Unlocked>>> = Mutex::new(None);

struct Unlocked {
    key: Zeroizing<[u8; 32]>,
    salt: String,
}

fn file(e: impl std::fmt::Display) -> VaultError {
    VaultError::File(e.to_string())
}

fn random<const N: usize>() -> Result<[u8; N], VaultError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(file)?;
    Ok(out)
}

fn derive(password: &Secret, kdf: &Kdf) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if kdf.name != "argon2id" {
        return Err(file(format!("unknown key derivation {:?}", kdf.name)));
    }
    let params = Params::new(kdf.m, kdf.t, kdf.p, Some(32)).map_err(file)?;
    let salt = B64.decode(&kdf.salt).map_err(file)?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.expose().as_bytes(), &salt, key.as_mut())
        .map_err(file)?;
    Ok(key)
}

fn read(path: &Path) -> Result<Stored, VaultError> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(VaultError::NoFile),
        Err(e) => return Err(file(e)),
    };
    let stored: Stored = serde_json::from_str(&text).map_err(|_| file("it is damaged"))?;
    if stored.header.version != VERSION {
        return Err(file(format!("version {} is not known", stored.header.version)));
    }
    Ok(stored)
}

fn aad(header: &Header) -> Vec<u8> {
    serde_json::to_vec(header).expect("a header serializes")
}

fn decrypt(stored: &Stored, key: &[u8; 32]) -> Result<BTreeMap<String, Secret>, VaultError> {
    let nonce: [u8; 24] = B64.decode(&stored.nonce).ok().and_then(|n| n.try_into().ok()).ok_or_else(|| file("it is damaged"))?;
    let data = B64.decode(&stored.data).map_err(|_| file("it is damaged"))?;
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    let aad = aad(&stored.header);
    let plain = Zeroizing::new(
        cipher
            .decrypt(&XNonce::from(nonce), Payload { msg: &data, aad: &aad })
            .map_err(|_| VaultError::WrongPassword)?,
    );
    let entries: BTreeMap<String, Secret> = serde_json::from_slice(&plain).map_err(|_| file("it is damaged"))?;
    // the names in the clear must be those inside
    if entries.keys().cloned().collect::<BTreeSet<_>>() != stored.header.names {
        return Err(file("it is damaged"));
    }
    Ok(entries)
}

/// Encrypted again with a fresh nonce, written beside and moved in place.
fn write(path: &Path, kdf: &Kdf, key: &[u8; 32], entries: &BTreeMap<String, Secret>) -> Result<(), VaultError> {
    let header = Header { version: VERSION, kdf: kdf.clone(), names: entries.keys().cloned().collect() };
    let plain = Zeroizing::new(serde_json::to_vec(&entries.iter().map(|(k, v)| (k, v.expose())).collect::<BTreeMap<_, _>>()).map_err(file)?);
    let nonce = random::<24>()?;
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    let aad = aad(&header);
    let data = cipher.encrypt(&XNonce::from(nonce), Payload { msg: &plain, aad: &aad }).map_err(|_| file("could not encrypt"))?;
    let stored = Stored { header, nonce: B64.encode(nonce), data: B64.encode(data) };
    let text = serde_json::to_string_pretty(&stored).map_err(file)? + "\n";

    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(file)?;
    }
    let temp = path.with_extension("json.new");
    let _ = fs::remove_file(&temp);
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temp)
        .map_err(file)?;
    out.write_all(text.as_bytes()).and_then(|()| out.sync_all()).map_err(file)?;
    fs::rename(&temp, path).map_err(file)
}

fn with_open<T>(path: &Path, f: impl FnOnce(&mut HashMap<PathBuf, Unlocked>) -> Result<T, VaultError>) -> Result<T, VaultError> {
    let mut open = OPEN.lock().unwrap_or_else(|e| e.into_inner());
    f(open.get_or_insert_with(HashMap::new)).map_err(|e| {
        if matches!(e, VaultError::NoFile) {
            // gone since: forget its key
            open.as_mut().map(|o| o.remove(path));
        }
        e
    })
}

struct Loaded {
    kdf: Kdf,
    entries: BTreeMap<String, Secret>,
    key: Zeroizing<[u8; 32]>,
}

/// The entries, read again from the file: another program (`tunneldeckctl`)
/// may have changed it. The salt changes only with the master password.
fn load(path: &Path, open: &HashMap<PathBuf, Unlocked>) -> Result<Loaded, VaultError> {
    let stored = read(path)?;
    let unlocked = open.get(path).ok_or(VaultError::Locked)?;
    if unlocked.salt != stored.header.kdf.salt {
        return Err(VaultError::Locked);
    }
    let entries = decrypt(&stored, &unlocked.key)?;
    Ok(Loaded { kdf: stored.header.kdf, entries, key: unlocked.key.clone() })
}

pub fn state(path: &Path) -> State {
    match read(path) {
        Err(VaultError::NoFile) => State::Missing,
        Ok(stored) => {
            let open = OPEN.lock().unwrap_or_else(|e| e.into_inner());
            let same = open.as_ref().and_then(|o| o.get(path)).is_some_and(|u| u.salt == stored.header.kdf.salt);
            if same { State::Open } else { State::Locked }
        }
        // damaged: the master password will not help, but the error shows then
        Err(_) => State::Locked,
    }
}

fn check_password(password: &Secret) -> Result<(), VaultError> {
    if password.expose().chars().count() < MIN_PASSWORD {
        return Err(file(format!("the master password needs at least {MIN_PASSWORD} characters")));
    }
    Ok(())
}

fn new_kdf() -> Result<Kdf, VaultError> {
    Ok(Kdf { name: "argon2id".into(), m: M_COST, t: T_COST, p: 1, salt: B64.encode(random::<16>()?) })
}

/// A new, empty file, open.
pub fn create(path: &Path, password: &Secret) -> Result<(), VaultError> {
    check_password(password)?;
    if path.exists() {
        return Err(file("it exists already"));
    }
    let kdf = new_kdf()?;
    let key = derive(password, &kdf)?;
    write(path, &kdf, &key, &BTreeMap::new())?;
    with_open(path, |open| {
        open.insert(path.to_owned(), Unlocked { key, salt: kdf.salt });
        Ok(())
    })
}

pub fn unlock(path: &Path, password: &Secret) -> Result<(), VaultError> {
    let stored = read(path)?;
    let key = derive(password, &stored.header.kdf)?;
    decrypt(&stored, &key)?;
    with_open(path, |open| {
        open.insert(path.to_owned(), Unlocked { key, salt: stored.header.kdf.salt.clone() });
        Ok(())
    })
}

pub fn lock(path: &Path) {
    let mut open = OPEN.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(o) = open.as_mut() {
        o.remove(path);
    }
}

/// Encrypted again under a new master password (and a new salt).
pub fn change(path: &Path, password: &Secret) -> Result<(), VaultError> {
    check_password(password)?;
    with_open(path, |open| {
        let entries = load(path, open)?.entries;
        let kdf = new_kdf()?;
        let key = derive(password, &kdf)?;
        write(path, &kdf, &key, &entries)?;
        open.insert(path.to_owned(), Unlocked { key, salt: kdf.salt });
        Ok(())
    })
}

pub fn get(path: &Path, name: &str) -> Result<Option<Secret>, VaultError> {
    with_open(path, |open| Ok(load(path, open)?.entries.remove(name)))
}

pub fn put(path: &Path, name: &str, value: Option<&Secret>) -> Result<(), VaultError> {
    with_open(path, |open| {
        let Loaded { kdf, mut entries, key } = load(path, open)?;
        match value {
            Some(v) => entries.insert(name.to_owned(), v.clone()),
            None => entries.remove(name),
        };
        write(path, &kdf, &key, &entries)
    })
}

/// From the names in the clear: no master password needed.
pub fn names(path: &Path) -> Result<BTreeSet<String>, VaultError> {
    match read(path) {
        Ok(stored) => Ok(stored.header.names),
        Err(VaultError::NoFile) => Ok(BTreeSet::new()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn scratch(what: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("td-vault-{what}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("secrets.json")
    }

    fn pw(s: &str) -> Secret {
        Secret::new(s)
    }

    #[test]
    fn keeps_secrets_under_the_master_password() {
        let path = scratch("keep");
        assert_eq!(state(&path), State::Missing);
        assert!(matches!(get(&path, "acme/password"), Err(VaultError::NoFile)));
        assert!(matches!(create(&path, &pw("short")), Err(VaultError::File(_))));
        create(&path, &pw("correct horse")).unwrap();
        assert_eq!(state(&path), State::Open);
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);

        put(&path, "acme/password", Some(&pw("s3cret"))).unwrap();
        put(&path, "acme/psk", Some(&pw("shared"))).unwrap();
        assert_eq!(get(&path, "acme/password").unwrap().unwrap().expose(), "s3cret");
        assert_eq!(names(&path).unwrap(), BTreeSet::from(["acme/password".into(), "acme/psk".into()]));
        // nothing in the clear but the names
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("s3cret") && !text.contains("shared"));

        lock(&path);
        assert_eq!(state(&path), State::Locked);
        assert!(matches!(get(&path, "acme/password"), Err(VaultError::Locked)));
        assert_eq!(names(&path).unwrap().len(), 2);
        assert!(matches!(unlock(&path, &pw("wrong horse")), Err(VaultError::WrongPassword)));
        unlock(&path, &pw("correct horse")).unwrap();
        put(&path, "acme/psk", None).unwrap();
        assert_eq!(get(&path, "acme/psk").unwrap(), None);

        // a new master password: the old one opens nothing any more
        change(&path, &pw("battery staple")).unwrap();
        assert_eq!(get(&path, "acme/password").unwrap().unwrap().expose(), "s3cret");
        lock(&path);
        assert!(matches!(unlock(&path, &pw("correct horse")), Err(VaultError::WrongPassword)));
        unlock(&path, &pw("battery staple")).unwrap();
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn notices_a_changed_list_of_names() {
        let path = scratch("names");
        create(&path, &pw("correct horse")).unwrap();
        put(&path, "acme/password", Some(&pw("s3cret"))).unwrap();
        let mut stored: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        stored["names"] = serde_json::json!(["other/password"]);
        fs::write(&path, stored.to_string()).unwrap();
        lock(&path);
        // the names are authenticated with the rest
        assert!(matches!(unlock(&path, &pw("correct horse")), Err(VaultError::WrongPassword)));
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
