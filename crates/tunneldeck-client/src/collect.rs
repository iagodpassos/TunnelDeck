//! Gathers what the audit and the snapshots look at. Nothing here needs
//! privileges, and nothing is changed.

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use tunneldeck_core::audit::{self, Input, Report};
use tunneldeck_core::profile::Settings;
use tunneldeck_core::session_file::{self, SessionFile};
use tunneldeck_core::snapshot::NetworkSnapshot;

use crate::paths;

/// The audit, and what could not be collected for it: a partial answer
/// must not pass for a clean one. `own_pids` are the tunnels of the
/// service's sessions.
pub fn audit(settings: &Settings, own_pids: &[u32]) -> (Report, Vec<String>) {
    let mut problems = Vec::new();
    let input = Input {
        interfaces: collected(tunneldeck_sys::interfaces(), &mut problems),
        dns_keys: collected(tunneldeck_sys::dns_keys(), &mut problems),
        resolvers: collected(tunneldeck_sys::resolvers(), &mut problems),
        processes: collected(tunneldeck_sys::processes(), &mut problems),
        routes: collected(tunneldeck_sys::route_table(), &mut problems),
        resolv_conf_head: tunneldeck_sys::resolv_conf_head(),
        leaked_configs: leaked_configs(&std::env::temp_dir()),
        sessions: sessions(&paths::script_sessions()),
        always_local: settings.always_local_hosts.clone(),
        own_pids: own_pids.to_vec(),
    };
    (audit::audit(&input), problems)
}

fn collected<T: Default>(result: tunneldeck_sys::Result<T>, problems: &mut Vec<String>) -> T {
    result.unwrap_or_else(|e| {
        // two readings may fail for the same reason (both of DNS, where it
        // cannot be read yet): said once
        let e = e.to_string();
        if !problems.contains(&e) {
            problems.push(e);
        }
        T::default()
    })
}

pub fn snapshot() -> tunneldeck_sys::Result<NetworkSnapshot> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    Ok(NetworkSnapshot::new(
        now,
        tunneldeck_sys::route_table()?,
        tunneldeck_sys::dns_keys()?,
        tunneldeck_sys::resolvers()?,
    ))
}

fn sessions(dir: &Path) -> Vec<SessionFile> {
    let Ok(entries) = fs::read_dir(dir) else { return Vec::new() };
    let mut out: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "session"))
        .filter_map(|p| session_file::parse(&fs::read_to_string(p).ok()?))
        .collect();
    out.sort_by(|a, b| a.conn.cmp(&b.conn));
    out
}

/// Temporary configurations a script wrote for openfortivpn and left as it
/// died: files
/// named by `mktemp` with a `password = ` line.
fn leaked_configs(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else { return Vec::new() };
    entries
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("tmp."))
        // file_type does not follow links, and a FIFO must not block us
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.path())
        .filter(|p| holds_password(p))
        .map(|p| p.display().to_string())
        .collect()
}

pub(crate) fn holds_password(path: &Path) -> bool {
    let opened = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    // these configurations are tiny; anything else is not one of them
    let Ok(file) = opened else { return false };
    if !file.metadata().is_ok_and(|m| m.is_file() && m.len() <= 64 * 1024) {
        return false;
    }
    BufReader::new(file).split(b'\n').map_while(Result::ok).any(|line| line.starts_with(b"password = "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_sessions_and_leaked_configs() {
        let dir = std::env::temp_dir().join(format!("tunneldeck-collect-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.session"), "conn=\"a\"\nstack=\"openvpn\"\niface=\"utun9\"\n").unwrap();
        fs::write(dir.join("a.log"), "conn=\"b\"\niface=\"utun9\"\n").unwrap();
        fs::write(dir.join("broken.session"), [0xff, 0xfe]).unwrap();
        fs::write(dir.join("tmp.leak"), "host = vpn.example.com\npassword = x\n").unwrap();
        fs::write(dir.join("tmp.other"), [0xff, b'\n', b'p']).unwrap();
        fs::write(dir.join("notes"), "password = x\n").unwrap();
        std::os::unix::fs::symlink(dir.join("tmp.leak"), dir.join("tmp.link")).unwrap();

        assert_eq!(sessions(&dir).iter().map(|s| s.conn.as_str()).collect::<Vec<_>>(), ["a"]);
        assert_eq!(leaked_configs(&dir), [dir.join("tmp.leak").display().to_string()]);
        assert!(sessions(&dir.join("missing")).is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }
}
