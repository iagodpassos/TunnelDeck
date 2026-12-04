//! Where the service keeps what each session needs.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct Layout {
    /// Emptied at boot, like the routes it describes. Only root gets in.
    pub run: PathBuf,
    /// What each tunnel's program printed, for the user to read.
    pub logs: PathBuf,
    /// Who owns each tunnel's log, alone: openvpn writes the username in
    /// it. Root when unset.
    pub log_owner: Option<u32>,
}

impl Layout {
    pub fn service() -> Self {
        if cfg!(target_os = "macos") {
            Self { run: "/var/run/tunneldeck/state".into(), logs: "/Library/Logs/TunnelDeck".into(), log_owner: None }
        } else {
            Self { run: "/run/tunneldeck/state".into(), logs: "/var/log/tunneldeck".into(), log_owner: None }
        }
    }

    /// Next to the development socket.
    pub fn dev(socket: &Path) -> Self {
        let base = socket.parent().unwrap_or(Path::new(".")).to_owned();
        Self { run: base.join("state"), logs: base.join("logs"), log_owner: None }
    }

    pub fn journal(&self) -> PathBuf {
        self.run.join("journal")
    }

    /// The configuration openvpn reads, gone once it has.
    pub fn session_dir(&self, id: &str) -> PathBuf {
        self.run.join("sessions").join(id)
    }

    /// A management socket. Under 104 bytes, the most macOS takes: the id
    /// is at most 64.
    pub fn socket(&self, id: &str) -> PathBuf {
        self.run.join("s").join(format!("{id}.sock"))
    }

    /// charon's VICI socket, as short.
    pub fn vici(&self, id: &str) -> PathBuf {
        self.run.join("s").join(format!("{id}.vici"))
    }

    pub fn log(&self, id: &str) -> PathBuf {
        self.logs.join(format!("{id}.log"))
    }

    pub fn create(&self) -> io::Result<()> {
        for dir in [self.run.clone(), self.journal(), self.run.join("sessions"), self.run.join("s")] {
            private_dir(&dir)?;
        }
        fs::DirBuilder::new().recursive(true).mode(0o755).create(&self.logs)
    }
}

/// Only its owner gets in, whatever it was before.
pub fn private_dir(dir: &Path) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_paths_fit() {
        let id = "a".repeat(64);
        let path = Layout::service().socket(&id);
        assert!(path.as_os_str().len() < 104, "{}", path.display());
    }
}
