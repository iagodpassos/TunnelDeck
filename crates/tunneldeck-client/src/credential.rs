//! A profile's credentials, wherever they are: a 1Password item, or the
//! profile's own fields beside the secrets the [`vault`] keeps for it. Both
//! come out as an [`Item`], which the rest reads the same way.

use tunneldeck_core::onepassword::Item;
use tunneldeck_core::profile::{CredentialRef, Profile, ProfileSet, SECRET_FIELDS, Stack};
use tunneldeck_core::secret::Secret;

use crate::connect;
use crate::onepassword::{self, FetchError};
use crate::vault::{self, VaultError};

#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    #[error("{0} reads its credentials from 1Password, which is turned off in TunnelDeck's settings")]
    OnePasswordOff(String),
    #[error(transparent)]
    Fetch(#[from] FetchError),
    #[error(transparent)]
    Vault(#[from] VaultError),
}

/// For 1Password, one call, which may ask for approval, and for OpenVPN one
/// more, that reads the configuration attached to the item; for a profile
/// kept here, the secrets its kind reads, which the keychain may ask about.
pub fn fetch(set: &ProfileSet, profile: &Profile) -> Result<Item, CredentialError> {
    let mut item = fetch_item(set, profile)?;
    let onepassword = matches!(profile.credential, CredentialRef::OnePassword { .. });
    // an item without exactly one is told about by what reads it
    if let (true, Stack::OpenVpn, Ok(file)) = (onepassword, profile.stack(), item.configuration()) {
        let text = onepassword::read_file(&set.settings, &profile.credential, &item, file)?;
        item.keep_config(text);
    }
    Ok(item)
}

/// The item alone: what it has attached is named, not read.
pub fn fetch_item(set: &ProfileSet, profile: &Profile) -> Result<Item, CredentialError> {
    match &profile.credential {
        CredentialRef::OnePassword { .. } => {
            if !set.onepassword_on() {
                return Err(CredentialError::OnePasswordOff(profile.name.clone()));
            }
            Ok(onepassword::fetch(&set.settings, &profile.credential)?)
        }
        CredentialRef::Local { fields } => {
            let mut out: Vec<(String, Secret)> =
                fields.iter().map(|(name, value)| (name.clone(), Secret::new(value.clone()))).collect();
            for field in connect::item_fields(profile.stack()).iter().filter(|f| SECRET_FIELDS.contains(&f.name)) {
                if let Some(secret) = vault::get(&set.settings, &profile.id, field.name)? {
                    out.push((field.name.to_owned(), secret));
                }
            }
            Ok(Item::from_fields(profile.name.clone(), out))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use tunneldeck_core::profile::StackParams;

    use super::*;

    fn profile(credential: CredentialRef) -> Profile {
        Profile {
            id: "acme".into(),
            name: "Acme".into(),
            primary: false,
            credential,
            aliases: BTreeMap::new(),
            keep_up: None,
            routing: Default::default(),
            params: StackParams::Forti {},
        }
    }

    #[test]
    fn onepassword_only_when_it_is_on() {
        let mut set = ProfileSet::default();
        set.settings.onepassword = Some(false);
        let p = profile(CredentialRef::OnePassword { vault: "Work".into(), item: "VPN".into(), account: None });
        set.profiles.push(p.clone());
        assert!(matches!(fetch(&set, &p), Err(CredentialError::OnePasswordOff(_))));
    }

    #[test]
    fn local_fields_with_the_secrets_kept_for_them() {
        let dir = std::env::temp_dir().join(format!("td-credential-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("secrets.json");
        vault::TEST_FILE.set(Some(path.clone()));
        vault::file::create(&path, &Secret::new("correct horse")).unwrap();
        let set = ProfileSet::default();
        let p = profile(CredentialRef::Local {
            fields: BTreeMap::from([("host".into(), "vpn.example.com".into()), ("username".into(), "alice".into())]),
        });
        // no password kept yet
        let item = fetch(&set, &p).unwrap();
        assert_eq!(item.title, "Acme");
        assert_eq!(item.get("host").unwrap().expose(), "vpn.example.com");
        assert!(item.get("password").is_none());
        vault::put(&set.settings, "acme", "password", Some(&Secret::new("s3cret"))).unwrap();
        // a kind that reads no psk does not ask for one
        vault::put(&set.settings, "acme", "psk", Some(&Secret::new("unused"))).unwrap();
        let item = fetch(&set, &p).unwrap();
        assert_eq!(item.get("password").unwrap().expose(), "s3cret");
        assert!(item.get("psk").is_none());
        // locked: the app asks for the master password
        vault::file::lock(&path);
        assert!(matches!(fetch(&set, &p), Err(CredentialError::Vault(VaultError::Locked))));
        vault::file::unlock(&path, &Secret::new("correct horse")).unwrap();
        vault::forget(&set.settings, "acme").unwrap();
        assert!(vault::stored(&set.settings).unwrap().is_empty());
        vault::TEST_FILE.set(None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
