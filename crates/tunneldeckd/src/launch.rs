//! Starting the tunnel's program and reaching its management interface.
//!
//! In production that is openvpn. Tests and the development mode use a
//! simulation that speaks the same management protocol and plugs a made-up
//! interface into a `FakeNet`, so that everything around it runs for real
//! without root.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot};
use tunneldeck_core::system::Interface;
use tunneldeck_sys::net::FakeNet;

use crate::tools::Tool;

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub struct Spec<'a> {
    pub dir: &'a Path,
    pub config: &'a Path,
    pub socket: &'a Path,
    pub log: &'a Path,
    pub log_owner: Option<u32>,
}

pub struct Launched {
    pub pid: u32,
    pub started: u64,
    /// Why it ended, once it has.
    pub exited: oneshot::Receiver<String>,
}

pub enum Launcher {
    OpenVpn(Option<Tool>),
    Sim(Arc<Sim>),
}

impl Launcher {
    /// Whether it can run at all: openvpn only once it is trusted, and only
    /// while it is still what was trusted.
    pub fn check(&self) -> Result<(), String> {
        match self {
            Launcher::OpenVpn(None) => {
                Err("openvpn was not found when the service was installed: install it, then click Update… in TunnelDeck".into())
            }
            Launcher::OpenVpn(Some(tool)) => tool
                .verify()
                .map_err(|e| format!("{e}; if you updated it, click Update… in TunnelDeck to trust it again")),
            Launcher::Sim(_) => Ok(()),
        }
    }

    pub fn launch(&self, spec: &Spec) -> io::Result<Launched> {
        match self {
            Launcher::OpenVpn(Some(tool)) => spawn_openvpn(tool, spec),
            Launcher::OpenVpn(None) => Err(io::Error::new(io::ErrorKind::NotFound, "openvpn is not trusted")),
            Launcher::Sim(sim) => Ok(sim.launch(spec.socket)),
        }
    }

    pub async fn connect(&self, socket: &Path) -> io::Result<Box<dyn Io>> {
        match self {
            Launcher::OpenVpn(_) => Ok(Box::new(UnixStream::connect(socket).await?)),
            Launcher::Sim(sim) => Ok(Box::new(sim.connect(socket).await?)),
        }
    }

    /// The process started then is still running.
    pub fn alive(&self, pid: u32, started: u64) -> bool {
        match self {
            Launcher::OpenVpn(_) => tunneldeck_sys::process_started(pid) == Some(started),
            Launcher::Sim(sim) => sim.lock().contains_key(&pid),
        }
    }

    /// Asks it to stop.
    pub fn terminate(&self, pid: u32, started: u64) {
        match self {
            Launcher::OpenVpn(_) => {
                if self.alive(pid, started) {
                    // SAFETY: plain system call; the pid was just checked.
                    unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
                }
            }
            Launcher::Sim(sim) => sim.kill(pid),
        }
    }

    pub fn kill(&self, pid: u32, started: u64) {
        match self {
            Launcher::OpenVpn(_) => {
                if self.alive(pid, started) {
                    // SAFETY: plain system call; the pid was just checked.
                    unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
                }
            }
            Launcher::Sim(sim) => sim.kill(pid),
        }
    }
}

/// openvpn's command line. Routes, DNS and scripts are all TunnelDeck's: none
/// of what the server pushes is applied, and nothing runs on the way.
pub fn arguments(spec: &Spec, modern: bool) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["--config".into(), spec.config.into()];
    for a in ["--script-security", "1", "--route-nopull"] {
        args.push(a.into());
    }
    for pushed in ["route", "redirect-gateway", "dhcp-option", "dns ", "ifconfig-ipv6", "route-ipv6"] {
        args.extend(["--pull-filter".into(), "ignore".into(), pushed.into()]);
    }
    for a in ["--auth-retry", "none", "--auth-nocache"] {
        args.push(a.into());
    }
    // 2.7 changes the system's DNS by itself unless told not to; 2.6 has no
    // such option and does not
    if modern {
        args.extend(["--dns-updown".into(), "disable".into()]);
    }
    args.extend(["--verb".into(), "3".into(), "--management".into(), spec.socket.into(), "unix".into()]);
    for a in ["--management-query-passwords", "--management-hold"] {
        args.push(a.into());
    }
    args
}

/// A fresh log per connection; the previous one is kept beside it. Only
/// its owner reads it: openvpn logs the username it is given (never the
/// password). The directory is root's, so the owner can write to the file
/// but not put anything else in its place.
fn open_log(path: &Path, owner: Option<u32>) -> io::Result<fs::File> {
    let old = path.with_extension("log.1");
    if fs::rename(path, &old).is_ok() {
        // from before logs were private, perhaps
        let _ = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&old)
            .and_then(|f| restrict(&f, owner));
    }
    let file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    // when the rename failed, the file kept its mode
    restrict(&file, owner)?;
    Ok(file)
}

fn restrict(file: &fs::File, owner: Option<u32>) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    match owner {
        Some(uid) => std::os::unix::fs::fchown(file, Some(uid), None),
        None => Ok(()),
    }
}

fn spawn_openvpn(tool: &Tool, spec: &Spec) -> io::Result<Launched> {
    let log = open_log(spec.log, spec.log_owner)?;
    let mut child = tokio::process::Command::new(&tool.path)
        .args(arguments(spec, tool.at_least(2, 7)))
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .current_dir(spec.dir)
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        // its own group: the tunnel outlives a restart of the service
        .process_group(0)
        .kill_on_drop(false)
        .spawn()?;
    let pid = child.id().ok_or_else(|| io::Error::other("openvpn ended at once"))?;
    // not reaped yet, so the pid is still this process
    let started = tunneldeck_sys::process_started(pid).unwrap_or(0);
    let (tx, exited) = oneshot::channel();
    tokio::spawn(async move {
        let why = match child.wait().await {
            Ok(status) => match status.code() {
                Some(0) => "openvpn stopped".to_owned(),
                Some(code) => format!("openvpn stopped with status {code}"),
                None => "openvpn was killed".to_owned(),
            },
            Err(e) => format!("openvpn: {e}"),
        };
        let _ = tx.send(why);
    });
    Ok(Launched { pid, started, exited })
}

/// Waits for a process the service did not start (one taken back after a
/// restart) to end.
pub fn watch(mgr: Arc<crate::session::Manager>, pid: u32, started: u64) -> oneshot::Receiver<String> {
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        while mgr.launcher().alive(pid, started) {
            if tx.is_closed() {
                return;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let _ = tx.send("openvpn stopped".to_owned());
    });
    rx
}

/// Simulated openvpn processes.
pub struct Sim {
    net: Arc<FakeNet>,
    next: AtomicU32,
    live: Mutex<HashMap<u32, SimHandle>>,
}

struct SimHandle {
    socket: PathBuf,
    clients: mpsc::Sender<DuplexStream>,
    task: tokio::task::JoinHandle<()>,
    iface: String,
}

impl Sim {
    pub fn new(net: Arc<FakeNet>) -> Arc<Self> {
        Arc::new(Self { net, next: AtomicU32::new(0), live: Mutex::new(HashMap::new()) })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u32, SimHandle>> {
        self.live.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn launch(self: &Arc<Self>, socket: &Path) -> Launched {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        // far above real pids, so that none is ever taken for one
        let pid = 4_000_000 + n;
        let iface = format!("utun{}", 100 + n % 900);
        let local = std::net::Ipv4Addr::new(10, 99, (n % 250) as u8, 2);
        let (clients, rx) = mpsc::channel(1);
        let (tx, exited) = oneshot::channel();
        let me = self.clone();
        let name = iface.clone();
        let task = tokio::spawn(async move {
            let why = simulate(rx, &me.net, &name, local).await;
            me.end(pid);
            let _ = tx.send(why);
        });
        self.lock().insert(pid, SimHandle { socket: socket.to_owned(), clients, task, iface });
        Launched { pid, started: 1, exited }
    }

    async fn connect(&self, socket: &Path) -> io::Result<DuplexStream> {
        let clients = self.lock().values().find(|h| h.socket == socket).map(|h| h.clients.clone());
        let clients = clients.ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        clients.send(theirs).await.map_err(|_| io::Error::from(io::ErrorKind::ConnectionRefused))?;
        Ok(ours)
    }

    /// As the kernel does: the interface goes, and every route through it.
    fn end(&self, pid: u32) {
        if let Some(h) = self.lock().remove(&pid) {
            let mut state = self.net.state();
            state.interfaces.retain(|i| i.name != h.iface);
            state.table.routes.retain(|r| r.iface != h.iface);
        }
    }

    fn kill(&self, pid: u32) {
        let task = self.lock().get(&pid).map(|h| h.task.abort_handle());
        if let Some(task) = task {
            task.abort();
        }
        self.end(pid);
    }
}

fn now() -> u64 {
    tunneldeck_core::session::now()
}

/// One simulated openvpn, from the hold to the end. The password "wrong" is
/// refused; any other is accepted.
async fn simulate(mut clients: mpsc::Receiver<DuplexStream>, net: &FakeNet, iface: &str, local: std::net::Ipv4Addr) -> String {
    let mut held = true;
    let mut connected = false;
    while let Some(stream) = clients.recv().await {
        let (read, mut write) = tokio::io::split(stream);
        let mut lines = BufReader::new(read).lines();
        let mut say = String::from(">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info\r\n");
        if held {
            say.push_str(">HOLD:Waiting for hold release:0\r\n");
        }
        if write.write_all(say.as_bytes()).await.is_err() {
            continue;
        }
        while let Ok(Some(line)) = lines.next_line().await {
            let t = now();
            let mut out = String::new();
            let mut end = None;
            match line.trim() {
                "state on" => out.push_str("SUCCESS: real-time state notification set to ON\r\n"),
                "log on" => out.push_str("SUCCESS: real-time log notification set to ON\r\n"),
                "state" => {
                    let name = if connected { "CONNECTED,SUCCESS" } else { "WAIT," };
                    out.push_str(&format!("{t},{name},{local},198.51.100.1,1194,,\r\nEND\r\n"));
                }
                "hold release" => {
                    held = false;
                    out.push_str("SUCCESS: hold release succeeded\r\n");
                    out.push_str(&format!(">STATE:{t},RESOLVE,,,,,,\r\n>STATE:{t},WAIT,,,,,,\r\n"));
                    out.push_str(">PASSWORD:Need 'Auth' username/password\r\n");
                }
                l if l.starts_with("username ") => out.push_str("SUCCESS: 'Auth' username entered, but not yet verified\r\n"),
                l if l.starts_with("password ") => {
                    let password = l.rsplit('"').nth(1);
                    out.push_str("SUCCESS: 'Auth' password entered, but not yet verified\r\n");
                    out.push_str(&format!(">STATE:{t},AUTH,,,,,,\r\n"));
                    if password == Some("wrong") {
                        out.push_str(">PASSWORD:Verification Failed: 'Auth'\r\n");
                        out.push_str(&format!(">STATE:{t},EXITING,auth-failure,,,,,\r\n"));
                        end = Some("openvpn stopped with status 1");
                    } else {
                        out.push_str(&format!(
                            ">LOG:{t},,PUSH: Received control message: 'PUSH_REPLY,route 10.99.0.0 255.255.0.0,\
                             dhcp-option DNS 10.99.0.53,dhcp-option DOMAIN sim.example,ifconfig {local} 255.255.255.0'\r\n\
                             >STATE:{t},GET_CONFIG,,,,,,\r\n>LOG:{t},,Opened utun device {iface}\r\n\
                             >STATE:{t},ASSIGN_IP,,{local},,,,\r\n"
                        ));
                        let mut state = net.state();
                        state.interfaces.retain(|i| i.name != iface);
                        state.interfaces.push(Interface { name: iface.into(), ipv4: vec![local] });
                        drop(state);
                        connected = true;
                        out.push_str(&format!(">STATE:{t},CONNECTED,SUCCESS,{local},198.51.100.1,1194,,\r\n"));
                    }
                }
                "signal SIGTERM" => {
                    out.push_str("SUCCESS: signal SIGTERM thrown\r\n");
                    out.push_str(&format!(">STATE:{t},EXITING,SIGTERM,,,,,\r\n"));
                    end = Some("openvpn stopped");
                }
                _ => out.push_str("ERROR: unknown command, enter 'help' for more options\r\n"),
            }
            let _ = write.write_all(out.as_bytes()).await;
            if let Some(why) = end {
                return why.to_owned();
            }
        }
    }
    "openvpn stopped".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logs_are_private_and_rotated() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("td-log-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("acme.log");
        fs::write(&path, "before").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        drop(open_log(&path, None).unwrap());
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(fs::read_to_string(path.with_extension("log.1")).unwrap(), "before");
        assert_eq!(mode(&path.with_extension("log.1")), 0o600);
        // a link put in its place is not followed
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), &path).unwrap();
        let _ = fs::remove_file(path.with_extension("log.1"));
        // the rename moves the link away first, so make it stay
        fs::create_dir(path.with_extension("log.1")).unwrap();
        assert!(open_log(&path, None).is_err());
        assert!(!dir.join("elsewhere").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn command_line() {
        let spec = Spec {
            dir: Path::new("/run/x"),
            config: Path::new("config.ovpn"),
            socket: Path::new("/run/s/acme.sock"),
            log: Path::new("/log"),
            log_owner: None,
        };
        let line = |modern| {
            arguments(&spec, modern).iter().map(|a| a.to_string_lossy().into_owned()).collect::<Vec<_>>().join(" ")
        };
        let modern = line(true);
        assert!(modern.starts_with("--config config.ovpn --script-security 1 --route-nopull --pull-filter ignore route "));
        assert!(modern.contains("--pull-filter ignore dns  --pull-filter"), "{modern}");
        assert!(modern.ends_with(
            "--auth-retry none --auth-nocache --dns-updown disable --verb 3 \
             --management /run/s/acme.sock unix --management-query-passwords --management-hold"
        ));
        assert!(!line(false).contains("dns-updown"));
    }
}
