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

#[test]
fn connects_a_simulated_tunnel() {
    use tunneldeck_client::service::Client;
    use tunneldeck_core::ipc::{Request, Response, StackRequest};
    use tunneldeck_core::secret::Secret;
    use tunneldeck_core::session::SessionState;

    let service = Service::start("conn");
    let endpoint = Endpoint::dev(service.socket());
    let mut client = Client::connect(&endpoint).unwrap();
    // the app waits like this, on a connection of its own
    let watching = std::thread::spawn({
        let endpoint = endpoint.clone();
        move || tunneldeck_client::service::watch(&endpoint, 0).unwrap()
    });
    let sessions = |client: &mut Client| match client.request(Request::Sessions {}).unwrap() {
        Response::Sessions { sessions } => sessions,
        other => panic!("{other:?}"),
    };
    let connect = Request::Connect {
        profile: "acme".into(),
        name: "Acme".into(),
        routing: tunneldeck_core::apply::Routing {
            routes: vec!["10.250.0.0/16".parse().unwrap()],
            ..Default::default()
        },
        stack: StackRequest::OpenVpn {
            config: Secret::new("client\ndev tun\nremote vpn.example.com 1194\nauth-user-pass\n"),
            username: Some(Secret::new("ana")),
            password: Some(Secret::new("pw")),
        },
    };
    assert!(matches!(client.request(connect).unwrap(), Response::Accepted {}));
    let deadline = Instant::now() + Duration::from_secs(10);
    // at once, not after the half minute a watch lasts without changes
    let seen = watching.join().unwrap();
    assert!(seen > 0 && Instant::now() < deadline);
    loop {
        let list = sessions(&mut client);
        if list.first().is_some_and(|s| s.state == SessionState::Connected) {
            assert!(list[0].iface.as_deref().is_some_and(|i| i.starts_with("utun")));
            break;
        }
        assert!(Instant::now() < deadline, "never connected: {list:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(matches!(client.request(Request::Disconnect { profile: "acme".into() }).unwrap(), Response::Accepted {}));
    while !sessions(&mut client).is_empty() {
        assert!(Instant::now() < deadline, "never disconnected");
        std::thread::sleep(Duration::from_millis(50));
    }
    // it changed since: a watch from that count answers at once
    assert!(tunneldeck_client::service::watch(&endpoint, seen).unwrap() > seen);
    assert!(Instant::now() < deadline);
}

#[test]
fn keeps_the_history_as_set() {
    use tunneldeck_client::history;
    let service = Service::start("hist");
    let endpoint = Endpoint::dev(service.socket());
    let found = history::read(&endpoint, 0, u64::MAX).unwrap();
    assert!(found.records.is_empty() && found.marks.is_empty());
    assert_eq!((found.enabled, found.keep_months), (true, 3));
    let set = history::set(&endpoint, Some(false), Some(12)).unwrap();
    assert_eq!((set.enabled, set.keep_months), (false, 12));
    assert!(history::set(&endpoint, None, Some(100_000)).is_err());
    // switching it off is itself written down, and survives an erasing
    assert_eq!(history::read(&endpoint, 0, u64::MAX).unwrap().marks.len(), 1);
    history::clear(&endpoint).unwrap();
    let after = history::read(&endpoint, 0, u64::MAX).unwrap();
    assert_eq!((after.enabled, after.keep_months, after.marks.len()), (false, 12, 1));
    // its files are the service's alone
    let dir = service.dir.join("history");
    assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
}
