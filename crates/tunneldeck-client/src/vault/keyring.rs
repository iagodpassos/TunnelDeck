//! The Secret Service, which GNOME Keyring and KWallet provide: items of the
//! default collection with `application`, `profile` and `field` attributes.
//! Unlocking it is the desktop's business: when it is locked (as after an
//! automatic login), the desktop asks for the keyring's password.

use std::collections::{BTreeSet, HashMap};

use secret_service::EncryptionType;
use secret_service::blocking::SecretService;
use tunneldeck_core::secret::Secret;

use super::{SERVICE, VaultError};

fn store(e: secret_service::Error) -> VaultError {
    use secret_service::Error;
    let what = match e {
        Error::Prompt | Error::PromptDisconnected => "it was not unlocked".to_owned(),
        Error::Locked => "it is locked".to_owned(),
        Error::Unavailable => "none is running in this session".to_owned(),
        Error::NoResult => "it has no default collection".to_owned(),
        e => e.to_string(),
    };
    VaultError::Store(format!("the keyring (GNOME Keyring or KWallet): {what}"))
}

fn connect() -> Result<SecretService<'static>, VaultError> {
    SecretService::connect(EncryptionType::Dh).map_err(store)
}

fn attributes<'a>(profile: &'a str, field: &'a str) -> HashMap<&'a str, &'a str> {
    HashMap::from([("application", SERVICE), ("profile", profile), ("field", field)])
}

pub fn get(profile: &str, field: &str) -> Result<Option<Secret>, VaultError> {
    let ss = connect()?;
    let found = ss.search_items(attributes(profile, field)).map_err(store)?;
    let Some(item) = found.unlocked.first().or(found.locked.first()) else {
        return Ok(None);
    };
    // the desktop asks for the keyring's password; this waits for it
    if item.is_locked().map_err(store)? {
        item.unlock().map_err(store)?;
    }
    let bytes = item.get_secret().map_err(store)?;
    String::from_utf8(bytes)
        .map(|s| Some(Secret::new(s)))
        .map_err(|_| VaultError::Store("the keyring: an entry is not text".into()))
}

pub fn put(profile: &str, field: &str, value: Option<&Secret>) -> Result<(), VaultError> {
    let ss = connect()?;
    match value {
        Some(v) => {
            let collection = ss.get_default_collection().map_err(store)?;
            if collection.is_locked().map_err(store)? {
                collection.unlock().map_err(store)?;
            }
            let label = format!("TunnelDeck: {profile} ({field})");
            collection
                .create_item(&label, attributes(profile, field), v.expose().as_bytes(), true, "text/plain")
                .map(|_| ())
                .map_err(store)
        }
        None => {
            let found = ss.search_items(attributes(profile, field)).map_err(store)?;
            for item in found.unlocked.iter().chain(&found.locked) {
                item.delete().map_err(store)?;
            }
            Ok(())
        }
    }
}

/// From the attributes, which a locked keyring shows too.
pub fn names() -> Result<BTreeSet<String>, VaultError> {
    let ss = connect()?;
    let found = ss.search_items(HashMap::from([("application", SERVICE)])).map_err(store)?;
    let mut out = BTreeSet::new();
    for item in found.unlocked.iter().chain(&found.locked) {
        let a = item.get_attributes().map_err(store)?;
        if let (Some(p), Some(f)) = (a.get("profile"), a.get("field")) {
            out.insert(format!("{p}/{f}"));
        }
    }
    Ok(out)
}
