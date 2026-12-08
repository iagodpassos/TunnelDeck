//! Cleaning what dead sessions left behind, as far as it is TunnelDeck's to
//! clean: the user's own files here, the service's DNS entries by the
//! service, which finds them itself. What other tools left is only listed.

use std::fs;
use std::path::Path;

use serde::Serialize;
use tunneldeck_core::audit::{DirtKind, Remedy};
use tunneldeck_core::ipc::{Request, Response};
use tunneldeck_core::profile::Settings;

use crate::collect;
use crate::service::{self, Endpoint};

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Cleaned {
    /// What went, for people.
    pub removed: Vec<String>,
    /// What should have gone and did not, with why.
    pub failed: Vec<String>,
}

pub fn clean(endpoint: &Endpoint, settings: &Settings) -> Cleaned {
    // looked at again now: the list on screen may be old
    let (report, _) = collect::audit(settings, &[]);
    let mut out = Cleaned::default();
    let mut for_service = false;
    for dirt in &report.dirt {
        match (&dirt.kind, dirt.remedy) {
            (DirtKind::LeakedConfig { path }, Some(Remedy::RemoveFile)) => match remove_config(Path::new(path)) {
                Ok(()) => out.removed.push(dirt.text.clone()),
                Err(e) => out.failed.push(format!("{}: {e}", dirt.text)),
            },
            (_, Some(Remedy::Service)) => for_service = true,
            _ => {}
        }
    }
    if for_service {
        let answer = service::ready(endpoint).and_then(|mut client| client.request(Request::Clean {}));
        match answer {
            Ok(Response::Cleaned { removed }) => out.removed.extend(removed),
            Ok(Response::Error { message, .. }) => out.failed.push(message),
            Ok(_) => out.failed.push("the service gave an unexpected answer".into()),
            Err(e) => out.failed.push(e.to_string()),
        }
    }
    out
}

/// Only while it still is what the audit found: a regular file, not a
/// link, with a password in it.
fn remove_config(path: &Path) -> std::io::Result<()> {
    if !collect::holds_password(path) {
        return Err(std::io::Error::other("it changed since it was found"));
    }
    fs::remove_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removes_only_what_still_holds_a_password() {
        let dir = std::env::temp_dir().join(format!("td-clean-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let leak = dir.join("tmp.leak");
        fs::write(&leak, "host = vpn.example.com\npassword = x\n").unwrap();
        let plain = dir.join("tmp.plain");
        fs::write(&plain, "host = vpn.example.com\n").unwrap();
        let link = dir.join("tmp.link");
        std::os::unix::fs::symlink(&leak, &link).unwrap();

        remove_config(&link).unwrap_err();
        assert!(leak.exists() && link.exists());
        remove_config(&plain).unwrap_err();
        assert!(plain.exists());
        remove_config(&leak).unwrap();
        assert!(!leak.exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}
