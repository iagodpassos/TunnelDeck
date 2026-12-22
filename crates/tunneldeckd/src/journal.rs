//! What each session has changed, kept on disk before every change so that
//! a service that stops in the middle (crash, update, restart) finds it
//! again: to take the tunnel back if it is still up, or to undo what it
//! left behind if not.
//!
//! The directory is under `/var/run`, which the system empties at boot,
//! together with every route and DNS entry the journal could mention.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tunneldeck_core::apply::{Applied, Routing};
use tunneldeck_core::ipsec::kernel::Kernel;
use tunneldeck_core::openvpn::push::Pushed;
use tunneldeck_core::profile::Stack;
use tunneldeck_core::validate;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub name: String,
    pub stack: Stack,
    /// The tunnel's process, once started, and when it started: with both,
    /// a later process that got the same number is not taken for it.
    pub pid: Option<u32>,
    pub started: Option<u64>,
    /// Its management socket.
    pub socket: PathBuf,
    pub routing: Routing,
    pub applied: Applied,
    /// What the server offered, to show again after a restart.
    #[serde(default)]
    pub pushed: Option<Pushed>,
    /// What charon put in the kernel, to remove should it be killed.
    #[serde(default)]
    pub ipsec: Option<Kernel>,
    /// Its place among the IPsec sessions, which share one charon: on
    /// Linux, the number of its interface.
    #[serde(default)]
    pub slot: Option<u8>,
    /// What marks the lines of the hook openconnect runs, to know them
    /// again after a restart.
    #[serde(default)]
    pub nonce: Option<String>,
    /// What ties its lines in the history together, when it is written
    /// down there.
    #[serde(default)]
    pub history: Option<String>,
}

pub struct Journal {
    dir: PathBuf,
}

impl Journal {
    pub fn open(dir: &Path) -> io::Result<Self> {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        Ok(Self { dir: dir.to_owned() })
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    /// Replaces the entry in one step: a reader sees the old one or the new
    /// one, never half of it.
    pub fn write(&self, entry: &Entry) -> io::Result<()> {
        let path = self.path(&entry.id);
        let temp = path.with_extension("json.new");
        let mut file = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&temp)?;
        serde_json::to_writer(&mut file, entry)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        fs::rename(&temp, &path)
    }

    pub fn remove(&self, id: &str) -> io::Result<()> {
        match fs::remove_file(self.path(id)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }

    /// Every readable entry. One that cannot be read is reported and left
    /// in place for a person to look at.
    pub fn load_all(&self) -> Vec<Entry> {
        let Ok(dir) = fs::read_dir(&self.dir) else { return Vec::new() };
        let mut out = Vec::new();
        for item in dir.flatten() {
            let path = item.path();
            if path.extension().is_none_or(|e| e != "json") {
                continue;
            }
            let entry = fs::read(&path).ok().and_then(|b| serde_json::from_slice::<Entry>(&b).ok());
            match entry {
                Some(e) if validate::id(&e.id).is_ok() && path == self.path(&e.id) => out.push(e),
                _ => eprintln!("journal: cannot read {}", path.display()),
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str) -> Entry {
        Entry {
            id: id.into(),
            name: "Acme".into(),
            stack: Stack::OpenVpn,
            pid: Some(42),
            started: Some(7),
            socket: "/x.sock".into(),
            routing: Routing::default(),
            applied: Applied { iface: Some("utun9".into()), ..Default::default() },
            pushed: None,
            ipsec: None,
            slot: None,
            nonce: None,
            history: None,
        }
    }

    #[test]
    fn keeps_entries_across_restarts() {
        let dir = std::env::temp_dir().join(format!("td-journal-{}", std::process::id()));
        let journal = Journal::open(&dir).unwrap();
        journal.write(&entry("b")).unwrap();
        journal.write(&entry("a")).unwrap();
        fs::write(dir.join("broken.json"), "{").unwrap();
        // a file whose name does not match its id is not trusted
        fs::write(dir.join("c.json"), serde_json::to_string(&entry("a")).unwrap()).unwrap();

        let again = Journal::open(&dir).unwrap();
        let ids: Vec<_> = again.load_all().into_iter().map(|e| e.id).collect();
        assert_eq!(ids, ["a", "b"]);
        again.remove("a").unwrap();
        again.remove("a").unwrap();
        assert_eq!(again.load_all().len(), 1);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(dir.join("b.json")).unwrap().permissions().mode() & 0o777, 0o600);
        fs::remove_dir_all(&dir).unwrap();
    }
}
