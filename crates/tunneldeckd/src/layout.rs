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
    /// Where charon's own files go, by name, when it may not get into
    /// `run` (see [`Layout::charon`]).
    pub charon: Option<PathBuf>,
    /// The history of the connections: kept across restarts of the
    /// computer, and root's alone.
    pub history: PathBuf,
}

/// What charon reads, listens on and writes.
pub struct CharonFiles {
    /// Where it runs.
    pub dir: PathBuf,
    pub conf: PathBuf,
    pub vici: PathBuf,
    /// What it logs, which only root reads.
    pub output: PathBuf,
}

impl Layout {
    pub fn service() -> Self {
        if cfg!(target_os = "macos") {
            Self {
                run: "/var/run/tunneldeck/state".into(),
                logs: "/Library/Logs/TunnelDeck".into(),
                log_owner: None,
                charon: None,
                history: "/Library/Application Support/TunnelDeck/history".into(),
            }
        } else {
            Self {
                run: "/run/tunneldeck/state".into(),
                logs: "/var/log/tunneldeck".into(),
                log_owner: None,
                charon: Some("/run".into()),
                history: "/var/lib/tunneldeck/history".into(),
            }
        }
    }

    /// Next to the development socket.
    pub fn dev(socket: &Path) -> Self {
        let base = socket.parent().unwrap_or(Path::new(".")).to_owned();
        let charon = cfg!(target_os = "linux").then(|| base.join("state"));
        Self { run: base.join("state"), logs: base.join("logs"), log_owner: None, charon, history: base.join("history") }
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

    /// The files of the charon every IPsec session shares: in a folder of
    /// its own. On Linux, Debian's and Ubuntu's AppArmor profile for charon
    /// (`usr.lib.ipsec.charon`) lets it read a configuration and make a
    /// socket in `/run/charon.*` alone, besides the system's, and closes any
    /// other file it is handed: there, by the service's name.
    pub fn shared_charon(&self) -> CharonFiles {
        let dir = self.run.join("charon");
        match &self.charon {
            Some(run) => {
                let file = |ext: &str| run.join(format!("charon.tunneldeck.{ext}"));
                CharonFiles { conf: file("conf"), vici: file("vici"), output: file("output"), dir }
            }
            None => CharonFiles {
                conf: dir.join("strongswan.conf"),
                // short, as a socket's path must be
                vici: dir.join("vici"),
                output: dir.join("output"),
                dir,
            },
        }
    }

    /// Where the files were while each IPsec session had a charon of its
    /// own, to remove those a service of then left.
    pub fn old_charon(&self, id: &str) -> CharonFiles {
        let dir = self.session_dir(id);
        match &self.charon {
            Some(run) => {
                let file = |ext: &str| run.join(format!("charon.tunneldeck-{id}.{ext}"));
                CharonFiles { conf: file("conf"), vici: file("vici"), output: file("output"), dir }
            }
            None => CharonFiles {
                conf: dir.join("strongswan.conf"),
                vici: self.run.join("s").join(format!("{id}.vici")),
                output: dir.join("output"),
                dir,
            },
        }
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
        for path in [Layout::service().socket(&id), Layout::service().shared_charon().vici] {
            assert!(path.as_os_str().len() < 104, "{}", path.display());
        }
    }
}
