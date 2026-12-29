//! Finds the programs the connections depend on.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use tunneldeck_core::ipc::SERVICE_CONFIG;
use tunneldeck_core::profile::{Settings, Stack};

use crate::onepassword;
use crate::run::run;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Tool {
    pub name: &'static str,
    /// The stacks that need it; none when they all may.
    pub stacks: Vec<Stack>,
    pub path: Option<PathBuf>,
    pub version: Option<String>,
    /// What the installed service runs in its place; `None` when it has
    /// none, or when it is not installed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<ServiceTool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ServiceTool {
    /// A copy of its own, made when it was installed; else the file itself,
    /// checked against changes.
    pub copy: bool,
    pub version: Option<String>,
    /// Made from what is installed now.
    pub current: bool,
}

/// From the service's configuration, which only the installer writes.
fn service_tool(tools: &Value, name: &str, found: Option<&Path>) -> Option<ServiceTool> {
    let tool = tools.get(name).filter(|t| t.is_object())?;
    // both sides resolved: /bin is a link to /usr/bin on Debian, and a
    // Homebrew path goes through links too. One that is gone stays as it was.
    let resolved = |p: &Path| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let source = tool.get("source").or_else(|| tool.get("path")).and_then(Value::as_str).map(Path::new);
    let installed = found.and_then(|p| fs::canonicalize(p).ok());
    Some(ServiceTool {
        copy: tool.get("libs").is_some_and(Value::is_string),
        version: tool.get("version").and_then(Value::as_str).map(Into::into),
        current: installed.is_some() && installed == source.map(resolved),
    })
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
    let service: Value =
        fs::read(SERVICE_CONFIG).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
    let service = service.get("tools").cloned().unwrap_or(Value::Null);
    // the system's own, which the service runs for the tunnel it carries itself
    let pppd = ["/usr/sbin/pppd", "/usr/bin/pppd"].iter().map(PathBuf::from).find(|p| p.is_file());
    [
        ("op", vec![], onepassword::locate(settings)),
        ("openvpn", vec![Stack::OpenVpn], command("openvpn")),
        ("charon", vec![Stack::Ipsec], charon),
        // it speaks both gateways' protocols
        ("openconnect", vec![Stack::Forti, Stack::Cisco], command("openconnect")),
        ("pppd", vec![Stack::SonicWall], pppd),
    ]
    .into_iter()
    .map(|(name, stacks, path)| Tool {
        name,
        stacks,
        version: path.as_ref().and_then(version),
        service: service_tool(&service, name, path.as_deref()),
        path,
    })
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
    fn tells_what_the_service_runs() {
        let tools = serde_json::json!({
            "openvpn": {"path": "/x/tools/openvpn/openvpn", "version": "2.7.10", "files": {},
                        "libs": "/x/tools/openvpn", "source": "/bin/ls"},
            "charon": {"path": "/nonexistent/charon", "version": "6.0.7", "files": {}},
        });
        let copy = service_tool(&tools, "openvpn", Some(Path::new("/bin/ls"))).unwrap();
        assert_eq!(copy, ServiceTool { copy: true, version: Some("2.7.10".into()), current: true });
        // Homebrew has another one now
        assert!(!service_tool(&tools, "openvpn", Some(Path::new("/bin/cat"))).unwrap().current);
        assert!(!service_tool(&tools, "openvpn", None).unwrap().current);
        let in_place = service_tool(&tools, "charon", Some(Path::new("/bin/ls"))).unwrap();
        assert!(!in_place.copy && !in_place.current);
        assert_eq!(service_tool(&tools, "openconnect", Some(Path::new("/bin/ls"))), None);
        assert_eq!(service_tool(&Value::Null, "openvpn", None), None);
    }

    #[test]
    fn lists_every_tool_even_when_missing() {
        let tools = tools(&Settings { op_path: Some("/nonexistent/op".into()), ..Default::default() });
        assert_eq!(tools.len(), 5);
        // one program for two kinds of gateway
        let openconnect = tools.iter().find(|t| t.name == "openconnect").unwrap();
        assert_eq!(openconnect.stacks, [Stack::Forti, Stack::Cisco]);
        assert_eq!((tools[0].name, &tools[0].path), ("op", &None));
        assert!(tools.iter().all(|t| t.path.is_some() || t.version.is_none()));
    }
}
