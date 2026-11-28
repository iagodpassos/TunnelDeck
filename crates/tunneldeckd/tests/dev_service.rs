//! Runs the real binary, unprivileged, and talks to it like the app does.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tunneldeck_client::service::{Endpoint, Status, status};

struct Service {
    child: Child,
    dir: PathBuf,
}

impl Service {
    fn start(name: &str) -> Self {
        Self::start_for(name, &[])
    }

    /// Answers only the given programs, if any.
    fn start_for(name: &str, clients: &[&str]) -> Self {
        // short: socket paths are limited to about 100 bytes
        let dir = std::env::temp_dir().join(format!("td-{name}-{}", std::process::id()));
        let mut command = command(&dir);
        for client in clients {
            command.args(["--client", client]);
        }
        let service = Self { child: command.spawn().unwrap(), dir };
        let deadline = Instant::now() + Duration::from_secs(10);
        while UnixStream::connect(service.socket()).is_err() {
            assert!(Instant::now() < deadline, "the service did not start");
            std::thread::sleep(Duration::from_millis(20));
        }
        service
    }

    fn socket(&self) -> PathBuf {
        self.dir.join("d.sock")
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn command(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tunneldeckd"));
    cmd.arg("--dev").arg("--socket").arg(dir.join("d.sock")).stderr(Stdio::null());
    cmd
}

#[test]
fn answers_the_client() {
    let service = Service::start("ok");
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(&service.dir), mode(&service.socket())), (0o700, 0o600));
    match status(&Endpoint::dev(service.socket())) {
        Status::Running { pid, dev, version, .. } => {
            assert_eq!((pid, dev), (service.child.id(), true));
            assert_eq!(version, env!("CARGO_PKG_VERSION"));
        }
        other => panic!("{other:?}"),
    }
    // the installed service must run as root, and this one does not
    assert!(!command(&service.dir).status().unwrap().success(), "a second instance took over");
    assert!(matches!(status(&Endpoint::dev(service.socket())), Status::Running { .. }));
}

#[cfg(target_os = "macos")]
fn this_program() -> String {
    let exe = std::env::current_exe().unwrap();
    let out = Command::new("/usr/bin/codesign").arg("-dvvv").arg(exe).output().unwrap();
    let text = String::from_utf8_lossy(&out.stderr).into_owned();
    text.lines().find_map(|l| l.strip_prefix("CDHash=")).expect(&text).to_owned()
}

#[cfg(target_os = "linux")]
fn this_program() -> String {
    std::env::current_exe().unwrap().display().to_string()
}

#[test]
fn answers_only_registered_programs() {
    let other = "0".repeat(40);
    let service = Service::start_for("other", &[&other]);
    let version = env!("CARGO_PKG_VERSION").to_owned();
    assert_eq!(status(&Endpoint::dev(service.socket())), Status::Unauthorized { version });

    let service = Service::start_for("this", &[&other, &this_program()]);
    assert!(matches!(status(&Endpoint::dev(service.socket())), Status::Running { .. }));
}

#[test]
fn drops_clients_that_send_garbage() {
    let service = Service::start("bad");
    for garbage in [&[0xff; 64][..], &[0, 0, 0, 2, b'{', b'x'], &[0, 0, 0, 0]] {
        let mut s = UnixStream::connect(service.socket()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(garbage).unwrap();
        let mut answer = Vec::new();
        // closing with unread input may reset the connection
        let _ = s.read_to_end(&mut answer);
        assert!(String::from_utf8_lossy(&answer).contains("bad_request"), "{garbage:?}");
    }
    assert!(matches!(status(&Endpoint::dev(service.socket())), Status::Running { .. }));
}
