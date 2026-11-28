//! Loading and saving `profiles.json`.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use tunneldeck_core::profile::ProfileSet;
use tunneldeck_core::validate::Invalid;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("{path}: {source}")]
    Io { path: String, source: io::Error },
    #[error("{path}: {source}")]
    Json { path: String, source: serde_json::Error },
    #[error("{path}: {source}")]
    Invalid { path: String, source: Invalid },
}

/// An absent file is an empty store.
pub fn load(path: &Path) -> Result<ProfileSet, StoreError> {
    let name = || path.display().to_string();
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(ProfileSet::default()),
        Err(source) => return Err(StoreError::Io { path: name(), source }),
    };
    let set: ProfileSet =
        serde_json::from_str(&text).map_err(|source| StoreError::Json { path: name(), source })?;
    set.validate().map_err(|source| StoreError::Invalid { path: name(), source })?;
    Ok(set)
}

pub fn save(path: &Path, set: &ProfileSet) -> Result<(), StoreError> {
    let name = || path.display().to_string();
    set.validate().map_err(|source| StoreError::Invalid { path: name(), source })?;
    let mut json =
        serde_json::to_string_pretty(set).map_err(|source| StoreError::Json { path: name(), source })?;
    json.push('\n');
    write_private(path, json.as_bytes()).map_err(|source| StoreError::Io { path: name(), source })
}

/// Replaces a file in one step, readable by its owner only.
pub fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let mut temp = path.as_os_str().to_owned();
    temp.push(format!(".{}.tmp", std::process::id()));
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .and_then(|mut f| f.write_all(contents).and_then(|()| f.sync_all()))
        .and_then(|()| fs::rename(&temp, path));
    if written.is_err() {
        let _ = fs::remove_file(&temp);
    }
    written
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn saves_and_loads() {
        let dir = std::env::temp_dir().join(format!("tunneldeck-store-{}", std::process::id()));
        let path = dir.join("sub/profiles.json");
        assert_eq!(load(&path).unwrap(), ProfileSet::default());

        let set: ProfileSet = serde_json::from_str(
            r#"{"version": 1, "profiles": [{"id": "acme", "name": "ACME", "stack": "forti",
                "credential": {"source": "1password", "vault": "Work", "item": "VPN ACME"}}]}"#,
        )
        .unwrap();
        save(&path, &set).unwrap();
        save(&path, &set).unwrap();
        assert_eq!(load(&path).unwrap(), set);
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);

        fs::write(&path, r#"{"version": 2}"#).unwrap();
        assert!(matches!(load(&path), Err(StoreError::Invalid { .. })));
        fs::write(&path, "{").unwrap();
        assert!(matches!(load(&path), Err(StoreError::Json { .. })));
        fs::remove_dir_all(&dir).unwrap();
    }
}
