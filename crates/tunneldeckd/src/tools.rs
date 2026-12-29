//! The programs the service runs as root, and the proof that they are still
//! the ones trusted when it was installed.
//!
//! Homebrew's files belong to the user, so any program of the user could
//! replace openvpn, or a library it loads, and have the service run it as
//! root. The installer copies each program, and every library it loads from
//! outside the system, into a folder only root can write (`--install-tools`),
//! and the service runs the copies: dyld takes their libraries from that
//! folder first (`DYLD_LIBRARY_PATH`, by file name), charon's plugins too,
//! which it opens by their path in Homebrew, and OpenSSL's `legacy` module,
//! which its openssl plugin loads (`OPENSSL_MODULES`). The SHA-256 of each
//! file is recorded, and checked before each start.
//!
//! A program signed with the hardened runtime would ignore that variable:
//! such a one is not copied, and runs where it is, checked by its hashes
//! as before. Updating a tool with Homebrew changes nothing for the service
//! until it is installed again.
//!
//! On Linux the tools come from the distribution's packages, which belong
//! to root and which its updates change: a tool is trusted when only root
//! can write it and every folder above it, checked again before each start.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::macho;

const MAX_FILES: usize = 64;

/// Where the copies go: beside the service's configuration, in folders
/// only root can write.
#[cfg(target_os = "macos")]
pub const COPIES: &str = "/Library/Application Support/TunnelDeck/tools";

#[cfg(target_os = "macos")]
const OPENVPN: [&str; 2] = ["/opt/homebrew/sbin/openvpn", "/usr/local/sbin/openvpn"];
#[cfg(not(target_os = "macos"))]
const OPENVPN: [&str; 2] = ["/usr/sbin/openvpn", "/usr/bin/openvpn"];
#[cfg(target_os = "macos")]
const OPENCONNECT: [&str; 2] = ["/opt/homebrew/bin/openconnect", "/usr/local/bin/openconnect"];
#[cfg(not(target_os = "macos"))]
const OPENCONNECT: [&str; 2] = ["/usr/sbin/openconnect", "/usr/bin/openconnect"];
#[cfg(target_os = "macos")]
const CHARON: &[&str] = &["/opt/homebrew/opt/strongswan/libexec/ipsec/charon", "/usr/local/opt/strongswan/libexec/ipsec/charon"];
/// Debian's, then Arch's and Fedora's
#[cfg(not(target_os = "macos"))]
const CHARON: &[&str] =
    &["/usr/lib/ipsec/charon", "/usr/libexec/ipsec/charon", "/usr/lib/strongswan/charon", "/usr/libexec/strongswan/charon"];

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tools {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openvpn: Option<Tool>,
    /// What a version that ran openfortivpn recorded: read, so that its
    /// file still loads, and let go.
    #[serde(default, skip_serializing, rename = "openfortivpn")]
    pub retired: Option<serde_json::Value>,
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
    /// A copy's folder, where dyld looks for its libraries first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub libs: Option<PathBuf>,
    /// What a copy was made from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<PathBuf>,
}

pub fn sha256(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(digest(&bytes))
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// A file that was not there, readable and runnable by all, writable by its
/// owner alone (root, when installing).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file =
        fs::OpenOptions::new().write(true).create_new(true).mode(0o755).custom_flags(libc::O_NOFOLLOW).open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o755))?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Only root can change the file, or any folder above it.
fn root_alone(path: &Path) -> Result<(), String> {
    for p in path.ancestors() {
        let meta = fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        crate::config::check_trusted(meta.uid(), meta.mode(), meta.is_symlink())
            .map_err(|e| format!("{}: {e}", p.display()))?;
    }
    Ok(())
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
        if !cfg!(target_os = "macos") {
            // a distribution's packages belong to root, the libraries they
            // load too, and its updates change them: checked by who can
            // write them, not by their hashes
            for file in std::iter::once(&path).chain(opened) {
                root_alone(file)?;
            }
            let version = version(&path, &fs::read(&path).unwrap_or_default());
            return Ok(Tool { path, version, files: BTreeMap::new(), libs: None, source: None });
        }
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
        Ok(Tool { path, version, files, libs: None, source: None })
    }

    /// Copies the program and its libraries into `staging`, side by side,
    /// as `dest` (where `staging` will be moved) will have them. Each file
    /// must still be the one described.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn copy(&self, staging: &Path, dest: &Path) -> Result<Tool, String> {
        let image = macho::parse(&fs::read(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?)
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        if image.restricted {
            return Err(format!(
                "{} is signed with the hardened runtime, which ignores DYLD_LIBRARY_PATH: it is checked where it is",
                self.path.display()
            ));
        }
        let leaf = |p: &Path| p.file_name().map(OsString::from).ok_or_else(|| format!("{}: no file name", p.display()));
        fs::DirBuilder::new().mode(0o755).create(staging).map_err(|e| format!("{}: {e}", staging.display()))?;
        let mut copied: BTreeMap<OsString, &String> = BTreeMap::new();
        let mut files = BTreeMap::new();
        for (file, want) in &self.files {
            let name = leaf(file)?;
            // dyld goes by the file name alone: two of the same name cannot be
            if let Some(other) = copied.insert(name.clone(), want) {
                if other != want {
                    return Err(format!("two libraries are named {}", name.to_string_lossy()));
                }
                continue;
            }
            let bytes = fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
            if &digest(&bytes) != want {
                return Err(format!("{} changed while it was copied", file.display()));
            }
            write_new(&staging.join(&name), &bytes).map_err(|e| format!("{}: {e}", staging.join(&name).display()))?;
            files.insert(dest.join(&name), want.clone());
        }
        Ok(Tool {
            path: dest.join(leaf(&self.path)?),
            version: self.version.clone(),
            files,
            libs: Some(dest.to_owned()),
            source: Some(self.path.clone()),
        })
    }

    /// Whether every file is still the one trusted.
    pub fn verify(&self) -> Result<(), String> {
        if !cfg!(target_os = "macos") {
            root_alone(&self.path)?;
        }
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
/// from the program's own title inside it. Never by running it: that
/// would run it as root before it is trusted.
fn version(path: &Path, bytes: &[u8]) -> Option<String> {
    let parts: Vec<_> = path.iter().filter_map(|p| p.to_str()).collect();
    if let Some(i) = parts.iter().position(|p| *p == "Cellar")
        && let Some(v) = parts.get(i + 2).filter(|v| v.starts_with(|c: char| c.is_ascii_digit()))
    {
        return Some((*v).to_owned());
    }
    let ends = |rest: &[u8], marks: &[u8]| rest.first().is_some_and(|b| marks.contains(b));
    match path.file_name()?.to_str()? {
        // "OpenVPN 2.6.14 aarch64-unknown-linux-gnu [SSL ...": its messages
        // name other versions too ("will be removed in OpenVPN 2.7.")
        "openvpn" => titled(bytes, b"OpenVPN ", |rest| {
            let word = rest.strip_prefix(b" ").unwrap_or_default();
            let word = &word[..word.iter().position(|b| *b == b' ' || *b == 0).unwrap_or(word.len())];
            word.contains(&b'-') || word.starts_with(b"[git:")
        }),
        "charon" | "charon-systemd" => titled(bytes, b"strongSwan ", |rest| ends(rest, b",\0")),
        // "v9.12-3+deb13u2" or "v9.21", after a byte that is not text
        "openconnect" => found(bytes, b"v", |before| before == 0 || !before.is_ascii(), |rest| ends(rest, b"-\0")),
        _ => None,
    }
}

/// The first `<prefix>X.Y[.Z]` that `after` says is the program's title.
fn titled(bytes: &[u8], prefix: &[u8], after: impl Fn(&[u8]) -> bool) -> Option<String> {
    found(bytes, prefix, |_| true, after)
}

/// [`titled`], for a prefix that only counts after a byte `before` accepts.
fn found(bytes: &[u8], prefix: &[u8], before: impl Fn(u8) -> bool, after: impl Fn(&[u8]) -> bool) -> Option<String> {
    let mut from = 0;
    while let Some(at) = bytes[from..].windows(prefix.len()).position(|w| w == prefix) {
        let start = from + at + prefix.len();
        if (from + at).checked_sub(1).is_some_and(|i| !before(bytes[i])) {
            from = start;
            continue;
        }
        let len = bytes[start..].iter().take(16).take_while(|b| b.is_ascii_digit() || **b == b'.').count();
        let v = &bytes[start..start + len];
        let whole = v.first().is_some_and(u8::is_ascii_digit) && v.last().is_some_and(u8::is_ascii_digit);
        if whole && v.contains(&b'.') && after(&bytes[start + len..]) {
            return Some(String::from_utf8_lossy(v).into_owned());
        }
        from = start;
    }
    None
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
        retired: None,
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

/// Copies every tool found into `dest`, a folder only root can write, and
/// describes the copies; a tool that cannot be copied stays where it is.
/// The copies are made beside it and take its place in one step: a tunnel
/// running from the old ones keeps them until it ends.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn install(dest: &Path) -> io::Result<Tools> {
    let found = describe_installed();
    let parent = dest.parent().ok_or_else(|| io::Error::other("no parent folder"))?;
    let name = dest.file_name().ok_or_else(|| io::Error::other("no folder name"))?.to_string_lossy().into_owned();
    let staging = parent.join(format!("{name}.new"));
    let old = parent.join(format!("{name}.old"));
    for leftover in [&staging, &old] {
        let _ = fs::remove_dir_all(leftover);
    }
    fs::DirBuilder::new().mode(0o755).create(&staging)?;
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o755))?;

    let copy = |tool: Option<Tool>, program: &str| {
        let tool = tool?;
        match tool.copy(&staging.join(program), &dest.join(program)) {
            Ok(copy) => Some(copy),
            Err(e) => {
                eprintln!("{program}: not copied: {e}");
                Some(tool)
            }
        }
    };
    let tools = Tools {
        openvpn: copy(found.openvpn, "openvpn"),
        retired: None,
        charon: copy(found.charon, "charon"),
        openconnect: copy(found.openconnect, "openconnect"),
    };

    match fs::symlink_metadata(dest) {
        Ok(m) if m.is_dir() => fs::rename(dest, &old)?,
        Ok(_) => fs::remove_file(dest)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    fs::rename(&staging, dest)?;
    let _ = fs::remove_dir_all(&old);
    Ok(tools)
}

/// Where charon opens its plugins from: `lib/ipsec/plugins` under its prefix
/// (Homebrew, Debian, Arch), or `lib64/strongswan/plugins` (Fedora).
fn charon_plugins(real: &Path) -> Result<PathBuf, String> {
    // <prefix>/libexec/ipsec/charon, <prefix>/lib/strongswan/charon...
    let prefix = real.ancestors().nth(3).ok_or_else(|| format!("{}: no prefix", real.display()))?;
    let ipsec = prefix.join("lib/ipsec/plugins");
    let fedora = prefix.join("lib64/strongswan/plugins");
    Ok(if !ipsec.is_dir() && fedora.is_dir() { fedora } else { ipsec })
}

/// OpenSSL's module with the old algorithms, beside the libcrypto that
/// charon's openssl plugin loads. The plugin always opens it, and the
/// MSCHAPv2 login of IKEv2 needs its MD4 and DES.
fn openssl_legacy(plugin: &Path) -> Option<PathBuf> {
    let image = macho::parse(&fs::read(plugin).ok()?).ok()?;
    let crypto = image.dylibs.iter().find(|d| d.starts_with('/') && d.contains("/libcrypto."))?;
    let module = Path::new(crypto).parent()?.join("ossl-modules/legacy.dylib");
    module.exists().then_some(module)
}

/// charon's plugins: only those the service's configuration names, each of
/// which must be there.
fn describe_charon(program: &Path) -> Result<Tool, String> {
    let real = fs::canonicalize(program).map_err(|e| format!("{}: {e}", program.display()))?;
    let dir = charon_plugins(&real)?;
    use tunneldeck_core::ipsec::{XFRM_IF_ID, config::Platform};
    let names = Platform::here(XFRM_IF_ID).plugins();
    let mut plugins: Vec<PathBuf> = names.iter().map(|p| dir.join(format!("libstrongswan-{p}.so"))).collect();
    if let Some(missing) = plugins.iter().find(|p| !p.exists()) {
        // Debian puts them in several packages; Arch and Fedora build
        // strongSwan without XAuth's client side
        let debian = cfg!(target_os = "linux") && Path::new("/etc/debian_version").exists();
        let package = match missing.file_name().and_then(|n| n.to_str()) {
            Some("libstrongswan-vici.so") if debian => " (Debian: strongswan-swanctl)",
            Some("libstrongswan-xauth-generic.so" | "libstrongswan-eap-mschapv2.so") if debian => {
                " (Debian: libcharon-extauth-plugins)"
            }
            Some("libstrongswan-unity.so" | "libstrongswan-eap-identity.so") if debian => {
                " (Debian: libcharon-extra-plugins)"
            }
            Some("libstrongswan-xauth-generic.so") if cfg!(target_os = "linux") => {
                " (this strongSwan was built without it, as Arch's and Fedora's are: it needs --enable-xauth-generic)"
            }
            _ => "",
        };
        return Err(format!("{} is missing{package}", missing.display()));
    }
    if cfg!(target_os = "macos") {
        match openssl_legacy(&dir.join("libstrongswan-openssl.so")) {
            Some(module) => plugins.push(module),
            None => eprintln!("charon: OpenSSL's legacy module was not found: IKEv2 logins will fail"),
        }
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
        for plugin in tunneldeck_core::ipsec::config::Platform::MacOs.plugins() {
            let name = format!("libstrongswan-{plugin}.so");
            assert!(tool.files.keys().any(|f| f.ends_with(&name)), "{name}");
        }
        assert!(tool.files.keys().any(|f| f.to_string_lossy().contains("libcharon")));
        assert!(!tool.files.keys().any(|f| f.ends_with("libstrongswan-stroke.so")));
        assert!(tool.version.is_some());
        tool.verify().unwrap();
        // OpenSSL's legacy module goes with them, beside the rest
        let dir = scratch("charon");
        let copy = tool.copy(&dir.join("charon"), &dir.join("charon")).unwrap();
        assert!(copy.files.contains_key(&dir.join("charon/legacy.dylib")), "{:?}", copy.files.keys());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    fn scratch(what: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("td-tools-{what}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn copies_beside_its_libraries() {
        let dir = scratch("copy");
        let tool = Tool::describe(Path::new("/bin/ls")).unwrap();
        let copy = tool.copy(&dir.join("staging"), &dir.join("final")).unwrap();
        assert_eq!(copy.path, dir.join("final/ls"));
        assert_eq!(copy.libs.as_deref(), Some(dir.join("final").as_path()));
        assert_eq!(copy.source.as_deref(), Some(Path::new("/bin/ls")));
        assert_eq!(copy.files.values().collect::<Vec<_>>(), tool.files.values().collect::<Vec<_>>());
        // checked where it will be, once moved there
        assert!(copy.verify().is_err());
        fs::rename(dir.join("staging"), dir.join("final")).unwrap();
        copy.verify().unwrap();
        assert_eq!(fs::metadata(&copy.path).unwrap().permissions().mode() & 0o777, 0o755);
        // a file that changed since it was described is not copied
        let mut stale = tool.clone();
        stale.files.insert("/bin/ls".into(), "0".repeat(64));
        assert!(stale.copy(&dir.join("again"), &dir.join("again")).unwrap_err().contains("changed"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn a_copy_runs_with_its_own_libraries() {
        // only where openvpn is installed
        let Some(program) = OPENVPN.iter().map(Path::new).find(|p| p.exists()) else { return };
        let dir = scratch("run");
        let tool = Tool::describe(program).unwrap();
        let copy = tool.copy(&dir.join("openvpn"), &dir.join("openvpn")).unwrap();
        let out = std::process::Command::new(&copy.path)
            .arg("--version")
            .env_clear()
            .env("DYLD_LIBRARY_PATH", copy.libs.as_ref().unwrap())
            .env("DYLD_PRINT_LIBRARIES", "1")
            .output()
            .unwrap();
        let printed = String::from_utf8_lossy(&out.stderr);
        // "dyld[pid]: <uuid> path", or without the uuid
        let loaded: Vec<&str> = printed
            .lines()
            .filter_map(|l| l.split_once("]: ").map(|(_, p)| p.split_once("> ").map_or(p, |(_, p)| p)))
            .collect();
        // every library from outside the system came from the copy's folder
        let outside: Vec<_> = loaded.iter().filter(|p| !is_system(p)).collect();
        assert_eq!(outside.len(), copy.files.len(), "{printed}");
        // dyld prints the real path: /private/var for /var
        let real = fs::canonicalize(&dir).unwrap();
        assert!(outside.iter().all(|p| Path::new(p).starts_with(&real)), "{printed}");
        assert!(String::from_utf8_lossy(&out.stdout).contains("OpenVPN"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    fn trusts_what_root_alone_can_write() {
        let tool = Tool::describe(Path::new("/usr/bin/ls")).unwrap();
        assert!(tool.files.is_empty() && tool.libs.is_none());
        tool.verify().unwrap();
        // a file of this user, which tests never run as root with
        let mine = std::env::temp_dir().join(format!("td-tool-{}", std::process::id()));
        fs::write(&mine, "").unwrap();
        assert!(Tool::describe(&mine).unwrap_err().contains("not owned by root"));
        let moved = Tool { path: mine.clone(), ..tool };
        assert!(moved.verify().is_err());
        fs::remove_file(&mine).unwrap();
    }

    #[test]
    fn reads_what_a_version_with_openfortivpn_wrote() {
        let old = r#"{"openvpn": {"path": "/x/openvpn", "files": {}},
                      "openfortivpn": {"path": "/x/openfortivpn", "version": "1.24.2",
                                       "files": {"/x/openfortivpn": "00"}}}"#;
        let tools: Tools = serde_json::from_str(old).unwrap();
        assert!(tools.openvpn.is_some() && tools.openconnect.is_none());
        // and writes nothing of it back
        assert!(!serde_json::to_string(&tools).unwrap().contains("openfortivpn"));
        assert!(serde_json::from_str::<Tools>(r#"{"wireguard": null}"#).is_err());
    }

    #[test]
    fn versions() {
        let p = Path::new("/opt/homebrew/Cellar/openvpn/2.7.9/sbin/openvpn");
        assert_eq!(version(p, b""), Some("2.7.9".into()));
        // as Debian's has them: messages that name other versions come first
        let debian = b"..removed in OpenVPN 2.7.\0with OpenVPN 2.1, '--script\0peers running OpenVPN 2.6.0 or higher)\0\
            OpenVPN 2.6.14 aarch64-unknown-linux-gnu [SSL (OpenSSL)]\0";
        assert_eq!(version(Path::new("/usr/sbin/openvpn"), debian), Some("2.6.14".into()));
        let git = b"\0OpenVPN 2.7.1 [git:release/2.7/abc] x86_64-pc-linux-gnu\0";
        assert_eq!(version(Path::new("/usr/sbin/openvpn"), git), Some("2.7.1".into()));
        assert_eq!(version(Path::new("/usr/sbin/openvpn"), b"nothing"), None);
        assert_eq!(version(Path::new("/usr/sbin/openvpn"), b"OpenVPN 2.6.14"), None);
        let charon = b"\0Starting IKE charon daemon (strongSwan 6.0.1, %s %s, %s)\0";
        assert_eq!(version(Path::new("/usr/lib/ipsec/charon"), charon), Some("6.0.1".into()));
        assert_eq!(version(Path::new("/usr/sbin/openconnect"), b"\0v9.12-3+deb13u2\0"), Some("9.12".into()));
        assert_eq!(version(Path::new("/usr/sbin/openconnect"), b"\0v1\0"), None);
        // Arch's: after the end of other data, not a NUL
        assert_eq!(version(Path::new("/usr/bin/openconnect"), b"Mw\xff\xffv9.21\0\0/etc"), Some("9.21".into()));
        assert_eq!(version(Path::new("/usr/bin/openconnect"), b"use v9.21-1 now\0"), None);
        let tool = |v: &str| Tool { path: p.into(), version: Some(v.into()), files: BTreeMap::new(), libs: None, source: None };
        assert!(tool("2.7.9").at_least(2, 7));
        assert!(!tool("2.6.14").at_least(2, 7));
        assert!(tool("3.0").at_least(2, 7));
    }

    #[test]
    fn finds_charons_plugins_where_each_system_keeps_them() {
        let root = std::env::temp_dir().join(format!("td-charon-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        // Arch: /usr/lib/strongswan/charon and /usr/lib/ipsec/plugins
        let arch = root.join("arch/usr");
        fs::create_dir_all(arch.join("lib/ipsec/plugins")).unwrap();
        assert_eq!(charon_plugins(&arch.join("lib/strongswan/charon")).unwrap(), arch.join("lib/ipsec/plugins"));
        // Debian: /usr/lib/ipsec/charon and /usr/lib/ipsec/plugins
        let debian = root.join("debian/usr/lib/ipsec");
        fs::create_dir_all(debian.join("plugins")).unwrap();
        assert_eq!(charon_plugins(&debian.join("charon")).unwrap(), debian.join("plugins"));
        // Homebrew: <prefix>/libexec/ipsec/charon and <prefix>/lib/ipsec/plugins
        let brew = root.join("brew");
        fs::create_dir_all(brew.join("lib/ipsec/plugins")).unwrap();
        assert_eq!(charon_plugins(&brew.join("libexec/ipsec/charon")).unwrap(), brew.join("lib/ipsec/plugins"));
        // Fedora: /usr/libexec/strongswan/charon and /usr/lib64/strongswan/plugins
        let fedora = root.join("fedora/usr");
        fs::create_dir_all(fedora.join("lib64/strongswan/plugins")).unwrap();
        assert_eq!(
            charon_plugins(&fedora.join("libexec/strongswan/charon")).unwrap(),
            fedora.join("lib64/strongswan/plugins")
        );
        // none: said where Debian keeps them
        let none = root.join("none/usr/lib/ipsec/charon");
        assert_eq!(charon_plugins(&none).unwrap(), root.join("none/usr/lib/ipsec/plugins"));
        fs::remove_dir_all(root).unwrap();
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
