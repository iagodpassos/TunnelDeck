//! Fetching an item with the 1Password CLI.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use tunneldeck_core::onepassword::{Attachment, Item, ItemError};
use tunneldeck_core::openvpn::config::MAX_CONFIG;
use tunneldeck_core::profile::{CredentialRef, Settings};
use tunneldeck_core::secret::Secret;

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

/// What is in a file attached to an item that [`fetch`] read: one more call,
/// and nothing of it touches the disk. The item says which file is its
/// configuration ([`Item::configuration`]), and that its ids are ids.
pub fn read_file(
    settings: &Settings,
    credential: &CredentialRef,
    item: &Item,
    file: &Attachment,
) -> Result<Secret, FetchError> {
    let op = locate(settings).ok_or(FetchError::NotFound)?;
    let mut cmd = read_command(&op, credential, item, file);
    let out = run_on_its_own(&mut cmd, TIMEOUT)?;
    if !out.status.success() {
        return Err(FetchError::Failed(out.stderr));
    }
    if out.stdout.len() > MAX_CONFIG {
        return Err(FetchError::Failed(format!("the file is larger than {} KiB", MAX_CONFIG / 1024)));
    }
    let text = std::str::from_utf8(&out.stdout).map_err(|_| FetchError::Failed("the file is not text".into()))?;
    Ok(Secret::new(text))
}

fn read_command(op: &Path, credential: &CredentialRef, item: &Item, file: &Attachment) -> Command {
    let mut cmd = Command::new(op);
    cmd.args(["read", "--no-newline", &format!("op://{}/{}/{}", item.vault, item.id, file.id)]);
    if let CredentialRef::OnePassword { account: Some(account), .. } = credential {
        cmd.args(["--account", account]);
    }
    cmd
}

/// Attaches `file` to the item, under the file's own name, in place of the
/// attachments in `replacing`: the only thing TunnelDeck ever writes to
/// 1Password, and only when asked. The file's path goes on the command line,
/// what is in it does not. Returns the item as it became.
pub fn attach(
    settings: &Settings,
    credential: &CredentialRef,
    file: &Path,
    replacing: &[&Attachment],
) -> Result<Item, FetchError> {
    let op = locate(settings).ok_or(FetchError::NotFound)?;
    let not_an_item = || FetchError::Failed("not a 1Password item".into());
    let mut cmd = attach_command(&op, credential, file, replacing).ok_or_else(not_an_item)?;
    let out = run_on_its_own(&mut cmd, TIMEOUT)?;
    if !out.status.success() {
        return Err(FetchError::Failed(out.stderr));
    }
    let json = std::str::from_utf8(&out.stdout).map_err(|_| FetchError::Failed("invalid output".into()))?;
    Ok(Item::parse(json)?)
}

fn attach_command(op: &Path, credential: &CredentialRef, file: &Path, replacing: &[&Attachment]) -> Option<Command> {
    let CredentialRef::OnePassword { vault, item, account } = credential else { return None };
    let mut cmd = Command::new(op);
    cmd.args(["item", "edit", item, "--vault", vault, "--format", "json"]);
    if let Some(account) = account {
        cmd.args(["--account", account]);
    }
    for old in replacing {
        cmd.arg(format!("{}[delete]", assignment_name(&old.name)));
    }
    cmd.arg(format!("[file]={}", file.to_str()?));
    Some(cmd)
}

/// A name in an assignment (`name[type]=value`): the dot parts a section
/// from a field there, and the equals sign ends the name.
fn assignment_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 2);
    for c in name.chars() {
        if matches!(c, '\\' | '.' | '=') {
            out.push('\\');
        }
        out.push(c);
    }
    out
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
    fn a_file_is_read_by_ids_alone() {
        let json = r#"{"id": "itemid01", "title": "VPN A", "vault": {"id": "vaultid1"},
            "files": [{"id": "fileid01", "name": "a b.ovpn", "size": 10}]}"#;
        let item = Item::parse(json).unwrap();
        let credential =
            CredentialRef::OnePassword { vault: "Work".into(), item: "VPN A".into(), account: Some("acme".into()) };
        let cmd = read_command(Path::new("/x/op"), &credential, &item, item.configuration().unwrap());
        let args: Vec<_> = cmd.get_args().collect();
        let reference = "op://vaultid1/itemid01/fileid01";
        assert_eq!(args, ["read", "--no-newline", reference, "--account", "acme"]);
    }

    #[test]
    fn attaching_names_the_path_and_what_goes() {
        let credential = CredentialRef::OnePassword { vault: "Work".into(), item: "VPN A".into(), account: None };
        let old = Attachment { id: "x".into(), name: "old.site=1.ovpn".into(), size: 1 };
        let cmd = attach_command(Path::new("/x/op"), &credential, Path::new("/tmp/t d/new.ovpn"), &[&old]).unwrap();
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(
            args,
            ["item", "edit", "VPN A", "--vault", "Work", "--format", "json", r"old\.site\=1\.ovpn[delete]",
             "[file]=/tmp/t d/new.ovpn"]
        );
        let local = CredentialRef::Local { fields: Default::default() };
        assert!(attach_command(Path::new("/x/op"), &local, Path::new("/tmp/new.ovpn"), &[]).is_none());
    }

    #[test]
    fn a_configured_path_must_be_absolute_and_exist() {
        let with = |p: &str| locate(&Settings { op_path: Some(p.into()), ..Default::default() });
        assert_eq!(with("op"), None);
        assert_eq!(with("/nonexistent/op"), None);
        assert_eq!(with("/bin/sh"), Some("/bin/sh".into()));
    }
}
