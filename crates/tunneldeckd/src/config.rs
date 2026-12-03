//! Who may talk to the service.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use anyhow::{Context, bail};
use serde::Deserialize;

use crate::tools::Tools;

#[cfg(target_os = "macos")]
pub const PATH: &str = "/Library/Application Support/TunnelDeck/service.json";
#[cfg(not(target_os = "macos"))]
pub const PATH: &str = "/etc/tunneldeck/service.json";

/// Written by the installer, as root.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    /// The user the service was installed for.
    allowed_uid: u32,
    /// The programs registered with it: code directory hashes on macOS,
    /// absolute paths elsewhere.
    clients: Vec<String>,
    /// The programs it may run, as they were when installed.
    #[serde(default)]
    tools: Tools,
}

pub struct Policy {
    pub uid: u32,
    /// `None` accepts any program of that user, in development only.
    pub clients: Option<Vec<String>>,
    pub dev: bool,
    pub tools: Tools,
}

impl Policy {
    pub fn dev(uid: u32, clients: Vec<String>) -> Self {
        Self { uid, clients: (!clients.is_empty()).then_some(clients), dev: true, tools: Tools::default() }
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        // whoever can change this file decides who controls the service
        for p in [path.parent().context("no parent directory")?, path] {
            let meta = fs::symlink_metadata(p).with_context(|| p.display().to_string())?;
            check_trusted(meta.uid(), meta.mode(), meta.is_symlink())
                .with_context(|| p.display().to_string())?;
        }
        Self::parse(&fs::read_to_string(path)?).with_context(|| path.display().to_string())
    }

    fn parse(json: &str) -> anyhow::Result<Self> {
        let file: File = serde_json::from_str(json)?;
        if file.allowed_uid == 0 {
            bail!("allowed_uid cannot be root");
        }
        if file.clients.is_empty() {
            bail!("no registered clients");
        }
        Ok(Self { uid: file.allowed_uid, clients: Some(file.clients), dev: false, tools: file.tools })
    }
}

fn check_trusted(uid: u32, mode: u32, symlink: bool) -> anyhow::Result<()> {
    if symlink {
        bail!("is a symbolic link");
    }
    if uid != 0 {
        bail!("is not owned by root");
    }
    if mode & 0o022 != 0 {
        bail!("can be written by others than root");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_strictly() {
        let p = Policy::parse(r#"{"allowed_uid": 501, "clients": ["abc"]}"#).unwrap();
        assert_eq!((p.uid, p.clients.unwrap().len(), p.dev, p.tools.openvpn), (501, 1, false, None));
        let with_tools = r#"{"allowed_uid": 501, "clients": ["abc"], "tools": {"openvpn":
            {"path": "/opt/x/openvpn", "version": "2.7.9", "files": {"/opt/x/openvpn": "ab"}}}}"#;
        let p = Policy::parse(with_tools).unwrap();
        assert_eq!(p.tools.openvpn.unwrap().version.as_deref(), Some("2.7.9"));
        for bad in [
            r#"{"allowed_uid": 0, "clients": ["abc"]}"#,
            r#"{"allowed_uid": 501, "clients": []}"#,
            r#"{"allowed_uid": 501}"#,
            r#"{"allowed_uid": 501, "clients": ["abc"], "dev": true}"#,
            r#"{"allowed_uid": 501, "clients": ["abc"], "tools": {"openssl": null}}"#,
            "",
        ] {
            assert!(Policy::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn trusts_only_what_root_alone_can_write() {
        assert!(check_trusted(0, 0o100644, false).is_ok());
        assert!(check_trusted(0, 0o40755, false).is_ok());
        assert!(check_trusted(501, 0o100644, false).is_err());
        assert!(check_trusted(0, 0o100664, false).is_err());
        assert!(check_trusted(0, 0o100646, false).is_err());
        assert!(check_trusted(0, 0o120755, true).is_err());
        // a real file of this user, which tests never run as root with
        let path = std::env::temp_dir().join(format!("td-config-{}", std::process::id()));
        fs::write(&path, "{}").unwrap();
        assert!(Policy::load(&path).is_err());
        fs::remove_file(&path).unwrap();
    }
}
