//! The programs the service runs as root, and the proof that they are still
//! the ones trusted when it was installed.
//!
//! Homebrew's files belong to the user, so any program of the user could
//! replace openvpn, or a library it loads, and have the service run it as
//! root. The installer records the SHA-256 of the program and of every
//! library it loads from outside the system (`--describe-tools`), and the
//! service checks them before each start. Between that check and the start
//! a file could still be swapped; copies only root can write are planned.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::macho;

const MAX_FILES: usize = 64;

#[cfg(target_os = "macos")]
const OPENVPN: [&str; 2] = ["/opt/homebrew/sbin/openvpn", "/usr/local/sbin/openvpn"];
#[cfg(not(target_os = "macos"))]
const OPENVPN: [&str; 2] = ["/usr/sbin/openvpn", "/usr/bin/openvpn"];
#[cfg(target_os = "macos")]
const OPENFORTIVPN: [&str; 2] = ["/opt/homebrew/bin/openfortivpn", "/usr/local/bin/openfortivpn"];
#[cfg(not(target_os = "macos"))]
const OPENFORTIVPN: [&str; 2] = ["/usr/bin/openfortivpn", "/usr/sbin/openfortivpn"];
#[cfg(target_os = "macos")]
const OPENCONNECT: [&str; 2] = ["/opt/homebrew/bin/openconnect", "/usr/local/bin/openconnect"];
#[cfg(not(target_os = "macos"))]
const OPENCONNECT: [&str; 2] = ["/usr/sbin/openconnect", "/usr/bin/openconnect"];
#[cfg(target_os = "macos")]
const CHARON: [&str; 2] = ["/opt/homebrew/opt/strongswan/libexec/ipsec/charon", "/usr/local/opt/strongswan/libexec/ipsec/charon"];
#[cfg(not(target_os = "macos"))]
const CHARON: [&str; 2] = ["/usr/lib/ipsec/charon", "/usr/libexec/ipsec/charon"];

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tools {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openvpn: Option<Tool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openfortivpn: Option<Tool>,
    /// strongSwan's daemon, with the plugins it loads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charon: Option<Tool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openconnect: Option<Tool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    /// The program itself, symbolic links resolved.
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Every file run with it, as it is loaded (a library through the link
    /// its name points to), and its SHA-256.
    pub files: BTreeMap<PathBuf, String>,
}

pub fn sha256(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect())
}

/// Libraries of the system come from its sealed volume: not the user's.
fn is_system(path: &str) -> bool {
    path.starts_with("/usr/lib/") || path.starts_with("/System/")
}

fn resolve(name: &str, loader: &Path, program: &Path, rpaths: &[PathBuf]) -> Option<PathBuf> {
    if let Some(rest) = name.strip_prefix("@loader_path/") {
        return Some(loader.parent()?.join(rest));
    }
    if let Some(rest) = name.strip_prefix("@executable_path/") {
        return Some(program.parent()?.join(rest));
    }
    if let Some(rest) = name.strip_prefix("@rpath/") {
        return rpaths.iter().map(|r| r.join(rest)).find(|p| p.exists());
    }
    name.starts_with('/').then(|| PathBuf::from(name))
}

impl Tool {
    /// Finds everything `program` loads and hashes it.
    pub fn describe(program: &Path) -> Result<Tool, String> {
        Self::describe_with(program, &[])
    }

    /// The same, with libraries it opens by itself (charon's plugins), and
    /// what those load.
    pub fn describe_with(program: &Path, opened: &[PathBuf]) -> Result<Tool, String> {
        let path = fs::canonicalize(program).map_err(|e| format!("{}: {e}", program.display()))?;
        let mut files = BTreeMap::new();
        let mut rpaths: Vec<PathBuf> = Vec::new();
        let mut queue = VecDeque::from([path.clone()]);
        queue.extend(opened.iter().cloned());
        while let Some(file) = queue.pop_front() {
            if files.contains_key(&file) {
                continue;
            }
            if files.len() == MAX_FILES {
                return Err(format!("{} loads more than {MAX_FILES} libraries", path.display()));
            }
            let bytes = fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let image = macho::parse(&bytes).map_err(|e| format!("{}: {e}", file.display()))?;
            for r in &image.rpaths {
                if let Some(r) = resolve(r, &file, &path, &[]) {
                    rpaths.push(r);
                }
            }
            for name in image.dylibs.iter().filter(|n| !is_system(n)) {
                let lib = resolve(name, &file, &path, &rpaths)
                    .ok_or_else(|| format!("{}: cannot find {name}", file.display()))?;
                queue.push_back(lib);
            }
            files.insert(file, Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect());
        }
        let version = version(&path, &fs::read(&path).unwrap_or_default());
        Ok(Tool { path, version, files })
    }

    /// Whether every file is still the one trusted.
    pub fn verify(&self) -> Result<(), String> {
        for (file, want) in &self.files {
            if &sha256(file)? != want {
                return Err(format!("{} changed since it was trusted", file.display()));
            }
        }
        Ok(())
    }

    /// `major.minor` or newer.
    pub fn at_least(&self, major: u32, minor: u32) -> bool {
        let Some(v) = &self.version else { return false };
        let mut parts = v.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
        (parts.next().unwrap_or(0), parts.next().unwrap_or(0)) >= (major, minor)
    }
}

/// From Homebrew's directory (`Cellar/openvpn/2.7.9/sbin/openvpn`), or else
/// from the version string inside the program. Never by running it: that
/// would run it as root before it is trusted.
fn version(path: &Path, bytes: &[u8]) -> Option<String> {
    let parts: Vec<_> = path.iter().filter_map(|p| p.to_str()).collect();
    if let Some(i) = parts.iter().position(|p| *p == "Cellar")
        && let Some(v) = parts.get(i + 2).filter(|v| v.starts_with(|c: char| c.is_ascii_digit()))
    {
        return Some((*v).to_owned());
    }
    let marker = b"OpenVPN 2.";
    let at = bytes.windows(marker.len()).position(|w| w == marker)? + "OpenVPN ".len();
    let v: String = bytes[at..].iter().take(16).take_while(|b| b.is_ascii_digit() || **b == b'.').map(|&b| b as char).collect();
    (!v.is_empty()).then_some(v)
}

/// What the installer records.
pub fn describe_installed() -> Tools {
    let find = |name: &str, places: &[&str]| {
        places.iter().map(Path::new).find(|p| p.exists()).and_then(|p| match Tool::describe(p) {
            Ok(tool) => Some(tool),
            Err(e) => {
                eprintln!("{name}: {e}");
                None
            }
        })
    };
    Tools {
        openvpn: find("openvpn", &OPENVPN),
        openfortivpn: find("openfortivpn", &OPENFORTIVPN),
        openconnect: find("openconnect", &OPENCONNECT),
        charon: CHARON.iter().map(Path::new).find(|p| p.exists()).and_then(|p| match describe_charon(p) {
            Ok(tool) => Some(tool),
            Err(e) => {
                eprintln!("charon: {e}");
                None
            }
        }),
    }
}

/// charon opens its plugins from `lib/ipsec/plugins` beside it: only those
/// the service's configuration names, each of which must be there.
fn describe_charon(program: &Path) -> Result<Tool, String> {
    let real = fs::canonicalize(program).map_err(|e| format!("{}: {e}", program.display()))?;
    // <prefix>/libexec/ipsec/charon
    let prefix = real.ancestors().nth(3).ok_or_else(|| format!("{}: no prefix", real.display()))?;
    let dir = prefix.join("lib/ipsec/plugins");
    let plugins: Vec<PathBuf> =
        tunneldeck_core::ipsec::config::PLUGINS.iter().map(|p| dir.join(format!("libstrongswan-{p}.so"))).collect();
    if let Some(missing) = plugins.iter().find(|p| !p.exists()) {
        return Err(format!("{} is missing", missing.display()));
    }
    Tool::describe_with(&real, &plugins)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "macos")]
    fn describes_a_program() {
        // only system libraries: the program alone is recorded
        let tool = Tool::describe(Path::new("/bin/ls")).unwrap();
        assert_eq!(tool.files.keys().collect::<Vec<_>>(), [Path::new("/bin/ls")]);
        tool.verify().unwrap();
        let mut changed = tool.clone();
        changed.files.insert("/bin/ls".into(), "0".repeat(64));
        assert!(changed.verify().is_err());
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn describes_charon_with_its_plugins() {
        // only where strongSwan is installed
        let Some(charon) = CHARON.iter().map(Path::new).find(|p| p.exists()) else { return };
        let tool = describe_charon(charon).unwrap();
        for plugin in tunneldeck_core::ipsec::config::PLUGINS {
            let name = format!("libstrongswan-{plugin}.so");
            assert!(tool.files.keys().any(|f| f.ends_with(&name)), "{name}");
        }
        assert!(tool.files.keys().any(|f| f.to_string_lossy().contains("libcharon")));
        assert!(!tool.files.keys().any(|f| f.ends_with("libstrongswan-stroke.so")));
        assert!(tool.version.is_some());
        tool.verify().unwrap();
    }

    #[test]
    fn versions() {
        let p = Path::new("/opt/homebrew/Cellar/openvpn/2.7.9/sbin/openvpn");
        assert_eq!(version(p, b""), Some("2.7.9".into()));
        assert_eq!(version(Path::new("/usr/sbin/openvpn"), b"..OpenVPN 2.6.14 x86_64.."), Some("2.6.14".into()));
        assert_eq!(version(Path::new("/usr/sbin/openvpn"), b"nothing"), None);
        let tool = |v: &str| Tool { path: p.into(), version: Some(v.into()), files: BTreeMap::new() };
        assert!(tool("2.7.9").at_least(2, 7));
        assert!(!tool("2.6.14").at_least(2, 7));
        assert!(tool("3.0").at_least(2, 7));
    }

    #[test]
    fn resolves_relative_names() {
        let loader = Path::new("/opt/x/lib/liba.dylib");
        let program = Path::new("/opt/x/bin/tool");
        assert_eq!(resolve("@loader_path/libb.dylib", loader, program, &[]), Some("/opt/x/lib/libb.dylib".into()));
        assert_eq!(resolve("@executable_path/../lib/c.dylib", loader, program, &[]), Some("/opt/x/bin/../lib/c.dylib".into()));
        assert_eq!(resolve("@rpath/missing.dylib", loader, program, &["/nonexistent".into()]), None);
        assert_eq!(resolve("relative.dylib", loader, program, &[]), None);
    }
}
