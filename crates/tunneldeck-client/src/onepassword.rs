//! Fetching an item with the 1Password CLI.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use tunneldeck_core::onepassword::{Item, ItemError};
use tunneldeck_core::profile::{CredentialRef, Settings};

use crate::run::run_on_its_own;

/// Long enough for the user to notice and approve the request.
const TIMEOUT: Duration = Duration::from_secs(120);
const USUAL_PLACES: [&str; 3] = ["/opt/homebrew/bin/op", "/usr/local/bin/op", "/usr/bin/op"];

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error("the 1Password CLI (op) was not found")]
    NotFound,
    #[error("running op: {0}")]
    Run(#[from] io::Error),
    #[error("op: {0}")]
    Failed(String),
    #[error(transparent)]
    Item(#[from] ItemError),
}

/// Apps do not inherit the shell's PATH, so it is never searched.
pub fn locate(settings: &Settings) -> Option<PathBuf> {
    match &settings.op_path {
        Some(path) => Some(PathBuf::from(path)).filter(|p| p.is_absolute() && p.is_file()),
        None => USUAL_PLACES.iter().map(PathBuf::from).find(|p| p.is_file()),
    }
}

/// Reads the whole item in one call: each call may ask for approval.
pub fn fetch(settings: &Settings, credential: &CredentialRef) -> Result<Item, FetchError> {
    let op = locate(settings).ok_or(FetchError::NotFound)?;
    let mut cmd = command(&op, credential).ok_or_else(|| FetchError::Failed("not a 1Password item".into()))?;
    let out = run_on_its_own(&mut cmd, TIMEOUT)?;
    if !out.status.success() {
        return Err(FetchError::Failed(out.stderr));
    }
    // a lossy conversion would leave an unwiped copy
    let json = std::str::from_utf8(&out.stdout).map_err(|_| FetchError::Failed("invalid output".into()))?;
    Ok(Item::parse(json)?)
}

fn command(op: &Path, credential: &CredentialRef) -> Option<Command> {
    let CredentialRef::OnePassword { vault, item, account } = credential else { return None };
    let mut cmd = Command::new(op);
    cmd.args(["item", "get", item, "--vault", vault, "--format", "json"]);
    if let Some(account) = account {
        cmd.args(["--account", account]);
    }
    Some(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_call_with_everything() {
        let credential =
            CredentialRef::OnePassword { vault: "Work".into(), item: "VPN A".into(), account: Some("acme".into()) };
        let cmd = command(Path::new("/x/op"), &credential).unwrap();
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(args, ["item", "get", "VPN A", "--vault", "Work", "--format", "json", "--account", "acme"]);
    }

    #[test]
    fn a_configured_path_must_be_absolute_and_exist() {
        let with = |p: &str| locate(&Settings { op_path: Some(p.into()), ..Default::default() });
        assert_eq!(with("op"), None);
        assert_eq!(with("/nonexistent/op"), None);
        assert_eq!(with("/bin/sh"), Some("/bin/sh".into()));
    }
}
