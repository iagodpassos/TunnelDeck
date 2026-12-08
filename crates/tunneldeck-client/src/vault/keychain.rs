//! The login keychain, as generic passwords of [`super::SERVICE`].
//!
//! The app is signed ad hoc, so an entry trusts the build that wrote it: a
//! newer one makes macOS ask once, with "Always Allow".

use std::collections::BTreeSet;

use security_framework::base::Error;
use security_framework::item::{ItemClass, ItemSearchOptions, Limit};
use security_framework::passwords;
use tunneldeck_core::secret::Secret;

use super::VaultError;

/// `errSecItemNotFound`.
const NOT_FOUND: i32 = -25300;

fn store(e: &Error) -> VaultError {
    VaultError::Store(format!("the keychain: {}", e.message().unwrap_or_else(|| e.code().to_string())))
}

pub fn get(service: &str, account: &str) -> Result<Option<Secret>, VaultError> {
    match passwords::get_generic_password(service, account) {
        Ok(mut bytes) => {
            let text = String::from_utf8(std::mem::take(&mut bytes));
            match text {
                Ok(s) => Ok(Some(Secret::new(s))),
                Err(e) => {
                    zeroize::Zeroize::zeroize(&mut e.into_bytes());
                    Err(VaultError::Store("the keychain: an entry is not text".into()))
                }
            }
        }
        Err(e) if e.code() == NOT_FOUND => Ok(None),
        Err(e) => Err(store(&e)),
    }
}

pub fn put(service: &str, account: &str, value: Option<&Secret>) -> Result<(), VaultError> {
    match value {
        Some(v) => passwords::set_generic_password(service, account, v.expose().as_bytes()).map_err(|e| store(&e)),
        None => match passwords::delete_generic_password(service, account) {
            Err(e) if e.code() != NOT_FOUND => Err(store(&e)),
            _ => Ok(()),
        },
    }
}

/// The accounts only: their attributes are read without the passwords, which
/// asks nothing.
pub fn names(service: &str) -> Result<BTreeSet<String>, VaultError> {
    let found = ItemSearchOptions::new()
        .class(ItemClass::generic_password())
        .service(service)
        .load_attributes(true)
        .limit(Limit::All)
        .search();
    match found {
        Ok(results) => Ok(results
            .iter()
            .filter_map(|r| r.simplify_dict())
            .filter_map(|d| d.get("acct").cloned())
            .collect()),
        Err(e) if e.code() == NOT_FOUND => Ok(BTreeSet::new()),
        Err(e) => Err(store(&e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Writes to the login keychain: run it by hand,
    /// `cargo test -p tunneldeck-client keychain -- --ignored`.
    #[test]
    #[ignore]
    fn keeps_and_forgets() {
        let service = "io.github.iagodpassos.tunneldeck.test";
        put(service, "acme/password", None).unwrap();
        assert_eq!(get(service, "acme/password").unwrap(), None);
        put(service, "acme/password", Some(&Secret::new("s3cret"))).unwrap();
        put(service, "acme/password", Some(&Secret::new("s3cret2"))).unwrap();
        assert_eq!(get(service, "acme/password").unwrap().unwrap().expose(), "s3cret2");
        assert!(names(service).unwrap().contains("acme/password"));
        put(service, "acme/password", None).unwrap();
        assert_eq!(get(service, "acme/password").unwrap(), None);
        assert!(!names(service).unwrap().contains("acme/password"));
    }
}
