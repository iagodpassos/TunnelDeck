//! The app's own socket, where `tunneldeckctl` asks the running app to
//! connect a profile that signs in through a browser (Cisco), as its Connect
//! button would, and hears how the sign-in goes. Only the user's processes
//! get in: the socket is the user's alone and the app checks who connected.
//! Nothing secret goes through it.
//!
//! One request per connection, a line of JSON; the app answers with lines
//! of JSON, [`Event`]s, until `done`. Described in `docs/ipc.md`.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Where the app listens: the session's runtime folder on Linux, the app's
/// data folder on macOS (or without one).
pub fn path() -> PathBuf {
    #[cfg(target_os = "linux")]
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|d| d.is_absolute()) {
        return dir.join("tunneldeck-app.sock");
    }
    crate::paths::data_dir().join("app.sock")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "snake_case")]
pub enum Request {
    Connect { profile: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    /// Where the sign-in stands, in the app's words (and language); the
    /// number to type on the phone, if any; whether the app's window waits
    /// for the user.
    Stage {
        text: String,
        #[serde(default)]
        number: String,
        #[serde(default)]
        needs_user: bool,
    },
    /// The sign-in is over: the service has the connection, or `error` says
    /// why not. Empty without a connection: the user gave up in the app.
    Done {
        #[serde(default)]
        error: String,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    #[error("the TunnelDeck app is not running")]
    NotRunning,
    #[error("the TunnelDeck app: {0}")]
    Io(#[from] io::Error),
    #[error("the TunnelDeck app answered something unexpected")]
    Garbled,
}

/// A request on its way, to read the app's answers from.
pub struct Link {
    reader: BufReader<UnixStream>,
}

/// The app's lines are short; a longer one is not the app.
const MAX_LINE: u64 = 64 * 1024;

impl Link {
    pub fn connect(profile: &str) -> Result<Link, LinkError> {
        Self::connect_at(&path(), profile)
    }

    pub fn connect_at(path: &Path, profile: &str) -> Result<Link, LinkError> {
        let mut stream = match UnixStream::connect(path) {
            Ok(s) => s,
            // no socket, or one the app left when it stopped
            Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => {
                return Err(LinkError::NotRunning);
            }
            Err(e) => return Err(e.into()),
        };
        let mut line = serde_json::to_vec(&Request::Connect { profile: profile.into() }).map_err(io::Error::other)?;
        line.push(b'\n');
        stream.write_all(&line)?;
        Ok(Link { reader: BufReader::new(stream) })
    }

    /// The app's next answer; `None` once it closed the connection without
    /// `done` (it quit).
    pub fn event(&mut self) -> Result<Option<Event>, LinkError> {
        let mut line = String::new();
        let read = (&mut self.reader).take(MAX_LINE).read_line(&mut line)?;
        if read == 0 {
            return Ok(None);
        }
        if !line.ends_with('\n') {
            return Err(LinkError::Garbled);
        }
        serde_json::from_str(&line).map(Some).map_err(|_| LinkError::Garbled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("td-link-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn asks_and_hears_until_done() {
        let dir = scratch("talk");
        let sock = dir.join("app.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let app = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let mut out = stream;
            out.write_all(b"{\"event\":\"stage\",\"text\":\"Signing in\xe2\x80\xa6\"}\n").unwrap();
            out.write_all(b"{\"event\":\"stage\",\"text\":\"Approve: 72\",\"number\":\"72\",\"needs_user\":false}\n")
                .unwrap();
            out.write_all(b"{\"event\":\"done\",\"error\":\"\"}\n").unwrap();
            line
        });
        let mut link = Link::connect_at(&sock, "acme").unwrap();
        assert_eq!(
            link.event().unwrap(),
            Some(Event::Stage { text: "Signing in…".into(), number: String::new(), needs_user: false })
        );
        assert!(matches!(link.event().unwrap(), Some(Event::Stage { number, .. }) if number == "72"));
        assert_eq!(link.event().unwrap(), Some(Event::Done { error: String::new() }));
        assert_eq!(link.event().unwrap(), None);
        let request: Request = serde_json::from_str(&app.join().unwrap()).unwrap();
        assert_eq!(request, Request::Connect { profile: "acme".into() });
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn no_app_and_a_socket_left_behind_are_the_same() {
        let dir = scratch("gone");
        let sock = dir.join("app.sock");
        assert!(matches!(Link::connect_at(&sock, "acme"), Err(LinkError::NotRunning)));
        drop(UnixListener::bind(&sock).unwrap());
        assert!(sock.exists());
        assert!(matches!(Link::connect_at(&sock, "acme"), Err(LinkError::NotRunning)));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn what_is_not_the_app_is_refused() {
        let dir = scratch("garbled");
        let sock = dir.join("app.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let app = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            BufReader::new(&stream).read_line(&mut String::new()).unwrap();
            stream.write_all(b"HTTP/1.1 200 OK\n").unwrap();
        });
        let mut link = Link::connect_at(&sock, "acme").unwrap();
        assert!(matches!(link.event(), Err(LinkError::Garbled)));
        app.join().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_socket_is_the_users() {
        let p = path();
        assert!(p.is_absolute());
        // the limit of a socket's path on macOS
        assert!(p.as_os_str().len() < 104, "{}", p.display());
    }
}
