//! Finds the programs the connections depend on.

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use serde::Serialize;
use tunneldeck_core::profile::{Settings, Stack};

use crate::onepassword;
use crate::run::run;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Tool {
    pub name: &'static str,
    /// The stack that needs it; `None` when they all do.
    pub stack: Option<Stack>,
    pub path: Option<PathBuf>,
    pub version: Option<String>,
}

const BIN_DIRS: [&str; 6] =
    ["/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/usr/sbin"];

/// strongSwan's daemon is never in a directory of commands.
const CHARON: [&str; 5] = [
    "/opt/homebrew/opt/strongswan/libexec/ipsec/charon",
    "/usr/local/opt/strongswan/libexec/ipsec/charon",
    "/usr/lib/ipsec/charon",
    "/usr/lib/strongswan/charon",
    "/usr/libexec/ipsec/charon",
];

pub fn tools(settings: &Settings) -> Vec<Tool> {
    let command = |name: &str| BIN_DIRS.iter().map(|d| PathBuf::from(d).join(name)).find(|p| p.is_file());
    let charon = CHARON.iter().map(PathBuf::from).find(|p| p.is_file());
    [
        ("op", None, onepassword::locate(settings)),
        ("openvpn", Some(Stack::OpenVpn), command("openvpn")),
        ("openfortivpn", Some(Stack::Forti), command("openfortivpn")),
        ("charon", Some(Stack::Ipsec), charon),
        ("openconnect", Some(Stack::Cisco), command("openconnect")),
    ]
    .into_iter()
    .map(|(name, stack, path)| Tool { name, stack, version: path.as_ref().and_then(version), path })
    .collect()
}

/// The first line of `--version` (openvpn exits with 1 after printing it).
fn version(path: &PathBuf) -> Option<String> {
    let out = run(Command::new(path).arg("--version"), Duration::from_secs(5)).ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().chain(out.stderr.lines()).map(str::trim).find(|l| !l.is_empty())?;
    Some(line.chars().take(80).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_every_tool_even_when_missing() {
        let tools = tools(&Settings { op_path: Some("/nonexistent/op".into()), ..Default::default() });
        assert_eq!(tools.len(), 5);
        assert_eq!((tools[0].name, &tools[0].path), ("op", &None));
        assert!(tools.iter().all(|t| t.path.is_some() || t.version.is_none()));
    }
}
