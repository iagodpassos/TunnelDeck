//! Where the secrets of a profile kept on this computer live: the macOS
//! keychain or, on Linux, the Secret Service (GNOME Keyring, KWallet) or a
//! file of TunnelDeck's own, encrypted with a master password. One entry per
//! profile and field (`password`, `psk`), named `<profile>/<field>`.

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde::Serialize;
use tunneldeck_core::profile::Settings;
#[cfg(target_os = "linux")]
use tunneldeck_core::profile::SecretStore;
use tunneldeck_core::secret::Secret;

pub mod file;
#[cfg(target_os = "macos")]
mod keychain;
#[cfg(target_os = "linux")]
mod keyring;

/// The keychain's service, the keyring's `application`.
pub const SERVICE: &str = "io.github.iagodpassos.tunneldeck";

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("the passwords file is locked: its master password is needed")]
    Locked,
    #[error("there is no passwords file yet: choose its master password first")]
    NoFile,
    #[error("the master password is not the right one")]
    WrongPassword,
    /// From the keychain or the keyring, in their words.
    #[error("{0}")]
    Store(String),
    #[error("the passwords file: {0}")]
    File(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Keychain,
    Keyring,
    File,
}

// Tests never reach the user's keychain: they use a passwords file, which
// is none until a test sets one for its own thread.
#[cfg(test)]
thread_local! {
    pub(crate) static TEST_FILE: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

pub fn kind(settings: &Settings) -> Kind {
    if cfg!(test) {
        return Kind::File;
    }
    #[cfg(target_os = "macos")]
    {
        let _ = settings;
        Kind::Keychain
    }
    #[cfg(target_os = "linux")]
    match settings.secrets.unwrap_or_default() {
        SecretStore::Keyring => Kind::Keyring,
        SecretStore::File => Kind::File,
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = settings;
        Kind::File
    }
}

/// The passwords file, beside the profiles.
pub fn file_path() -> PathBuf {
    #[cfg(test)]
    {
        TEST_FILE.with_borrow(Clone::clone).unwrap_or_else(|| PathBuf::from("/nonexistent/tunneldeck/secrets.json"))
    }
    #[cfg(not(test))]
    {
        crate::paths::profiles().with_file_name("secrets.json")
    }
}

/// What the settings show: where the secrets are, and whether they can be
/// reached without asking.
#[derive(Debug, Serialize)]
pub struct State {
    pub kind: Kind,
    /// For the file: `missing`, `locked` or `open`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<file::State>,
}

pub fn state(settings: &Settings) -> State {
    let kind = kind(settings);
    State { kind, file: (kind == Kind::File).then(|| file::state(&file_path())) }
}

fn name(profile: &str, field: &str) -> String {
    format!("{profile}/{field}")
}

pub fn get(settings: &Settings, profile: &str, field: &str) -> Result<Option<Secret>, VaultError> {
    let name = name(profile, field);
    match kind(settings) {
        #[cfg(target_os = "macos")]
        Kind::Keychain => keychain::get(SERVICE, &name),
        #[cfg(target_os = "linux")]
        Kind::Keyring => keyring::get(profile, field),
        Kind::File => file::get(&file_path(), &name),
        #[allow(unreachable_patterns)]
        _ => Err(unavailable()),
    }
}

/// `None` removes it.
pub fn put(settings: &Settings, profile: &str, field: &str, value: Option<&Secret>) -> Result<(), VaultError> {
    let name = name(profile, field);
    match kind(settings) {
        #[cfg(target_os = "macos")]
        Kind::Keychain => keychain::put(SERVICE, &name, value),
        #[cfg(target_os = "linux")]
        Kind::Keyring => keyring::put(profile, field, value),
        Kind::File => file::put(&file_path(), &name, value),
        #[allow(unreachable_patterns)]
        _ => Err(unavailable()),
    }
}

/// Which `<profile>/<field>` have a secret, without reading any: nothing
/// asks the user for this.
pub fn stored(settings: &Settings) -> Result<BTreeSet<String>, VaultError> {
    match kind(settings) {
        #[cfg(target_os = "macos")]
        Kind::Keychain => keychain::names(SERVICE),
        #[cfg(target_os = "linux")]
        Kind::Keyring => keyring::names(),
        Kind::File => file::names(&file_path()),
        #[allow(unreachable_patterns)]
        _ => Err(unavailable()),
    }
}

/// Every secret of a profile, as it is removed.
pub fn forget(settings: &Settings, profile: &str) -> Result<(), VaultError> {
    let prefix = format!("{profile}/");
    for name in stored(settings)?.iter().filter(|n| n.starts_with(&prefix)) {
        put(settings, profile, &name[prefix.len()..], None)?;
    }
    Ok(())
}

#[allow(dead_code)]
fn unavailable() -> VaultError {
    VaultError::Store("this system has no keychain TunnelDeck can use".into())
}
