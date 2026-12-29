//! Starting the tunnel's programs and reaching them.
//!
//! In production those are openvpn (driven through its management interface),
//! openconnect and the SonicWall tunnel (their standard input and output) and charon
//! (VICI). Tests and the
//! development mode use simulations that behave the same way and plug a
//! made-up interface into a `FakeNet`, so that everything around them runs
//! for real without root.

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

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot};
use tunneldeck_core::profile::Stack;
use tunneldeck_core::system::Interface;
use tunneldeck_sys::net::FakeNet;

use crate::tools::{Tool, Tools};

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub type Input = Box<dyn AsyncWrite + Unpin + Send>;
/// What the program prints, as it comes.
pub type Output = mpsc::Receiver<Vec<u8>>;

pub struct Spec<'a> {
    pub dir: &'a Path,
    pub config: &'a Path,
    /// openvpn's management socket; for openconnect, the file its output
    /// goes to, which only root reads.
    pub socket: &'a Path,
    pub log: &'a Path,
    pub log_owner: Option<u32>,
    /// Where charon's output goes, which only root reads.
    pub output: &'a Path,
}

pub struct Launched {
    pub pid: u32,
    pub started: u64,
    /// Why it ended, once it has.
    pub exited: oneshot::Receiver<String>,
}

/// charon, and what it logs.
pub struct Logging {
    pub launched: Launched,
    pub output: Output,
}

/// Where the patched charon waits for a one-time code (`/etc` is root's).
pub const OTP_FILE: &str = "/etc/ipsec.otp";
/// charon's pid file. One left by a charon that was killed keeps the next
/// from starting, should its number be some other process's by then.
const CHARON_PID: &str = "/var/run/charon.pid";

/// openconnect or the SonicWall tunnel, with its standard input to answer it
/// and what it prints.
pub struct Talking {
    pub launched: Launched,
    pub input: Input,
    pub output: Output,
}

pub enum Launcher {
    /// The programs trusted when the service was installed.
    Real(Box<Tools>),
    Sim(Arc<Sim>),
}

pub fn program(stack: Stack) -> &'static str {
    match stack {
        Stack::OpenVpn => "openvpn",
        Stack::Ipsec => "charon",
        Stack::Forti | Stack::Cisco => "openconnect",
        // the service itself, as `tunneldeckd nx-tunnel`
        Stack::SonicWall => "the SonicWall tunnel",
    }
}

impl Launcher {
    fn tool(&self, stack: Stack) -> Option<&Tool> {
        match (self, stack) {
            (Launcher::Real(tools), Stack::OpenVpn) => tools.openvpn.as_ref(),
            (Launcher::Real(tools), Stack::Ipsec) => tools.charon.as_ref(),
            (Launcher::Real(tools), Stack::Forti | Stack::Cisco) => tools.openconnect.as_ref(),
            _ => None,
        }
    }

    /// Whether it can run the stack's program at all: only once it is
    /// trusted, and only while it is still what was trusted.
    pub fn check(&self, stack: Stack) -> Result<(), String> {
        let name = program(stack);
        match self {
            Launcher::Sim(_) => Ok(()),
            // nothing to install but the system's pppd
            Launcher::Real(_) if stack == Stack::SonicWall => crate::nx::pppd().map(|_| ()),
            Launcher::Real(_) => match self.tool(stack) {
                None => Err(format!(
                    "{name} was not found when the service was installed: install it, then click Update… in TunnelDeck"
                )),
                Some(tool) => tool.verify().map_err(|e| {
                    if tool.libs.is_some() {
                        format!("{e}; click Install Again… in TunnelDeck's diagnostics to copy it again")
                    } else {
                        format!("{e}; if you updated it, click Update… in TunnelDeck to trust it again")
                    }
                }),
            },
        }
    }

    pub fn launch(&self, spec: &Spec) -> io::Result<Launched> {
        match self {
            Launcher::Real(_) => match self.tool(Stack::OpenVpn) {
                Some(tool) => spawn_openvpn(tool, spec),
                None => Err(io::Error::new(io::ErrorKind::NotFound, "openvpn is not trusted")),
            },
            Launcher::Sim(sim) => Ok(sim.launch(spec.socket)),
        }
    }

    /// The hash of the public key of the certificate a FortiGate shows,
    /// when the system or the profile trusts it: what openconnect is then
    /// told to accept, and nothing else. It goes to the gateway to see.
    pub fn pin(&self, gateway: &tunneldeck_core::forti::config::Gateway) -> Result<String, crate::tls::NoPin> {
        match self {
            Launcher::Real(_) => crate::tls::pin(&gateway.host, gateway.port, &gateway.trusted_certs),
            // one whose name starts with "selfsigned" signed its own
            Launcher::Sim(_) if gateway.host.starts_with("selfsigned") => {
                let digest = "ab".repeat(32);
                if gateway.trusted_certs.contains(&digest) {
                    Ok(format!("sha256:{}", "cd".repeat(32)))
                } else {
                    Err(crate::tls::NoPin::Untrusted(digest))
                }
            }
            Launcher::Sim(_) => Ok(format!("sha256:{}", "ef".repeat(32))),
        }
    }

    /// openconnect for a FortiGate, with these arguments; the password
    /// goes on its standard input, and a one-time code after it.
    pub fn launch_forti(&self, spec: &Spec, args: &[String]) -> io::Result<Talking> {
        match self {
            Launcher::Real(_) => match self.tool(Stack::Forti) {
                Some(tool) => spawn_talking(tool, spec, args.iter().map(OsString::from).collect(), "openconnect"),
                None => Err(io::Error::new(io::ErrorKind::NotFound, "openconnect is not trusted")),
            },
            Launcher::Sim(sim) => Ok(sim.launch_forti(args)),
        }
    }

    /// The service's own program as one SonicWall tunnel: what to do goes
    /// on its standard input.
    pub fn launch_sonicwall(&self, spec: &Spec) -> io::Result<Talking> {
        match self {
            Launcher::Real(_) => {
                let tool = Tool {
                    path: std::env::current_exe()?,
                    version: None,
                    files: Default::default(),
                    libs: None,
                    source: None,
                };
                spawn_talking(&tool, spec, vec!["nx-tunnel".into()], "the SonicWall tunnel")
            }
            Launcher::Sim(sim) => Ok(sim.launch_sonicwall()),
        }
    }

    /// openconnect, with these arguments; the session's cookie goes on its
    /// standard input.
    pub fn launch_openconnect(&self, spec: &Spec, args: &[String]) -> io::Result<Talking> {
        match self {
            Launcher::Real(_) => match self.tool(Stack::Cisco) {
                Some(tool) => spawn_talking(tool, spec, args.iter().map(OsString::from).collect(), "openconnect"),
                None => Err(io::Error::new(io::ErrorKind::NotFound, "openconnect is not trusted")),
            },
            Launcher::Sim(sim) => Ok(sim.launch_openconnect(args)),
        }
    }

    /// charon, its configuration named by `STRONGSWAN_CONF`, its VICI socket
    /// at `spec.socket`. The service has none running by then.
    pub fn launch_charon(&self, spec: &Spec, otp: &Path) -> io::Result<Logging> {
        match self {
            Launcher::Real(_) => match self.tool(Stack::Ipsec) {
                Some(tool) => {
                    if self.other_charon(&[]).is_none() {
                        let _ = fs::remove_file(CHARON_PID);
                    }
                    spawn_charon(tool, spec)
                }
                None => Err(io::Error::new(io::ErrorKind::NotFound, "charon is not trusted")),
            },
            Launcher::Sim(sim) => Ok(sim.launch_charon(spec.socket, spec.config, otp)),
        }
    }

    /// Where a one-time code goes for charon to read.
    pub fn otp_file(&self, layout: &crate::layout::Layout) -> PathBuf {
        match self {
            Launcher::Real(_) => OTP_FILE.into(),
            Launcher::Sim(_) => layout.run.join("ipsec.otp"),
        }
    }

    /// A charon the service did not start (`ours` are those it did): the
    /// system takes one at a time (its pid file, the IKE ports).
    pub fn other_charon(&self, ours: &[u32]) -> Option<u32> {
        match self {
            Launcher::Real(_) => {
                // on Linux the system's may be systemd's
                let charon = |name: &str| name == "charon" || name == "charon-systemd";
                let all = tunneldeck_sys::processes().ok()?;
                all.into_iter().find(|p| charon(&p.name) && !ours.contains(&p.pid)).map(|p| p.pid)
            }
            Launcher::Sim(sim) => match sim.foreign_charon.load(Ordering::Relaxed) {
                0 => None,
                pid => Some(pid),
            },
        }
    }

    /// An openconnect the service did not start (a script's): two would
    /// fight over the same routes, and the gateway may count both logins.
    pub fn other_openconnect(&self, ours: &[u32]) -> Option<u32> {
        match self {
            Launcher::Real(_) => tunneldeck_sys::processes()
                .ok()?
                .into_iter()
                .find(|p| p.name == "openconnect" && !ours.contains(&p.pid))
                .map(|p| p.pid),
            Launcher::Sim(sim) => match sim.foreign_openconnect.load(Ordering::Relaxed) {
                0 => None,
                pid => Some(pid),
            },
        }
    }

    /// What an openconnect, a SonicWall tunnel or a charon taken back after a restart prints
    /// from now on.
    pub fn follow_output(&self, output: &Path, log: &Path, log_owner: Option<u32>) -> io::Result<Output> {
        match self {
            Launcher::Real(_) => follow(output, true, Some(append_log(log, log_owner)?)),
            // a simulation does not outlive the service
            Launcher::Sim(_) => Ok(silent()),
        }
    }

    /// What a charon taken back after a restart logs from now on. Its
    /// sessions' logs are written by who hands the lines out.
    pub fn follow_charon(&self, output: &Path) -> io::Result<Output> {
        match self {
            Launcher::Real(_) => follow(output, true, None),
            Launcher::Sim(_) => Ok(silent()),
        }
    }

    /// A session's log, anew or (taken back after a restart) carried on.
    pub fn session_log(&self, log: &Path, log_owner: Option<u32>, carry_on: bool) -> io::Result<fs::File> {
        if carry_on { append_log(log, log_owner) } else { open_log(log, log_owner) }
    }

    pub async fn connect(&self, socket: &Path) -> io::Result<Box<dyn Io>> {
        match self {
            Launcher::Real(_) => Ok(Box::new(UnixStream::connect(socket).await?)),
            Launcher::Sim(sim) => Ok(Box::new(sim.connect(socket).await?)),
        }
    }

    /// The process started then is still running.
    pub fn alive(&self, pid: u32, started: u64) -> bool {
        match self {
            Launcher::Real(_) => tunneldeck_sys::process_started(pid) == Some(started),
            Launcher::Sim(sim) => sim.lock().contains_key(&pid),
        }
    }

    /// Asks it to stop. The signal goes to its whole group, which it leads.
    pub fn terminate(&self, pid: u32, started: u64) {
        self.signal(pid, started, libc::SIGTERM);
    }

    pub fn kill(&self, pid: u32, started: u64) {
        self.signal(pid, started, libc::SIGKILL);
    }

    fn signal(&self, pid: u32, started: u64, signal: libc::c_int) {
        match self {
            Launcher::Real(_) => {
                if self.alive(pid, started) {
                    // SAFETY: plain system call. The pid was just checked, and
                    // it leads its own group (`process_group(0)`).
                    unsafe { libc::kill(-(pid as libc::pid_t), signal) };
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

/// The same connection's log, after a restart of the service.
fn append_log(path: &Path, owner: Option<u32>) -> io::Result<fs::File> {
    let file =
        fs::OpenOptions::new().append(true).create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(path)?;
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

/// Waits for a child, and says why it ended.
fn reap(mut child: tokio::process::Child, name: &'static str) -> io::Result<Launched> {
    let pid = child.id().ok_or_else(|| io::Error::other(format!("{name} ended at once")))?;
    // not reaped yet, so the pid is still this process
    let started = tunneldeck_sys::process_started(pid).unwrap_or(0);
    let (tx, exited) = oneshot::channel();
    tokio::spawn(async move {
        let why = match child.wait().await {
            Ok(status) => match status.code() {
                Some(0) => format!("{name} stopped"),
                Some(code) => format!("{name} stopped with status {code}"),
                None => format!("{name} was killed"),
            },
            Err(e) => format!("{name}: {e}"),
        };
        let _ = tx.send(why);
    });
    Ok(Launched { pid, started, exited })
}

fn command(tool: &Tool, dir: &Path) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(&tool.path);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        // what they print is read: in English (openconnect otherwise takes
        // the language of the system's preferences)
        .env("LC_ALL", "C")
        .current_dir(dir)
        // its own group: the tunnel outlives a restart of the service
        .process_group(0)
        .kill_on_drop(false);
    // a copy's libraries, from beside it (see tools.rs)
    if let Some(libs) = &tool.libs {
        cmd.env("DYLD_LIBRARY_PATH", libs);
        // OpenSSL's modules too, which it would open from Homebrew's folder
        cmd.env("OPENSSL_MODULES", libs);
    }
    // Homebrew's OpenSSL and GnuTLS read their configuration from its etc
    // folder, which the user can write: OpenSSL's can load any library
    // (a provider, an engine) into the program. None, then: the defaults.
    #[cfg(target_os = "macos")]
    cmd.env("OPENSSL_CONF", "/dev/null").env("GNUTLS_SYSTEM_PRIORITY_FILE", "/dev/null");
    cmd
}

fn spawn_openvpn(tool: &Tool, spec: &Spec) -> io::Result<Launched> {
    let log = open_log(spec.log, spec.log_owner)?;
    let child = command(tool, spec.dir)
        .args(arguments(spec, tool.at_least(2, 7)))
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()?;
    reap(child, "openvpn")
}

/// openconnect and the SonicWall tunnel read what is secret on their
/// standard input. What they print goes to a file only root reads, which
/// the service follows (it never reads what the user can write) and copies
/// into the user's log; a file, not a pipe, so that it outlives the service.
/// `spec.socket` is that file.
fn spawn_talking(tool: &Tool, spec: &Spec, args: Vec<OsString>, name: &'static str) -> io::Result<Talking> {
    let log = open_log(spec.log, spec.log_owner)?;
    let output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(spec.socket)?;
    let mut cmd = command(tool, spec.dir);
    cmd.args(args).stdin(Stdio::piped()).stdout(output.try_clone()?).stderr(output);
    let mut child = cmd.spawn()?;
    let input = child.stdin.take().ok_or_else(|| io::Error::other("no standard input"))?;
    let output = follow(spec.socket, false, Some(log))?;
    Ok(Talking { launched: reap(child, name)?, input: Box::new(input), output })
}

/// What it logs goes to a file only root reads, as openconnect's does:
/// each session's lines are copied to its log by who hands them out. The
/// configuration names no other file of the user's: only the plugins it
/// lists are loaded, and nothing is included.
fn spawn_charon(tool: &Tool, spec: &Spec) -> io::Result<Logging> {
    let path = spec.output;
    // one a crash left, when it is not in the session's folder
    let _ = fs::remove_file(path);
    let output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let child = command(tool, spec.dir)
        .env("STRONGSWAN_CONF", spec.config)
        .stdin(Stdio::null())
        .stdout(output.try_clone()?)
        .stderr(output)
        .spawn()?;
    let output = follow(path, false, None)?;
    Ok(Logging { launched: reap(child, "charon")?, output })
}

/// Output that never comes, and never ends either: an ended output would
/// mean the program is gone.
pub fn silent() -> Output {
    let (tx, rx) = mpsc::channel(1);
    tokio::spawn(async move { tx.closed().await });
    rx
}

/// What of a program's output goes to the user's log: all of it but the
/// lines of the openconnect hook, which carry the session's nonce, and what
/// openconnect says of each heartbeat of a FortiGate, every few seconds.
#[derive(Default)]
struct Censor {
    held: Vec<u8>,
    at: At,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum At {
    #[default]
    Start,
    Shown,
    Hidden,
}

/// Whether a line that starts so is kept from the log: `None` when it is
/// too short yet to tell.
fn hides(start: &[u8]) -> Option<bool> {
    use tunneldeck_core::openconnect::{hook::MARK, output};
    let mut undecided = false;
    for mark in [MARK.as_bytes(), output::UNKNOWN_PACKET.as_bytes()] {
        if start.starts_with(mark) {
            return Some(true);
        }
        undecided |= mark.starts_with(start);
    }
    match output::is_dump(start) {
        Some(true) => Some(true),
        Some(false) if !undecided => Some(false),
        _ => None,
    }
}

impl Censor {
    fn pass(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut data = std::mem::take(&mut self.held);
        data.extend_from_slice(chunk);
        let mut out = Vec::new();
        let mut rest = &data[..];
        while !rest.is_empty() {
            let (line, complete) = match rest.iter().position(|&b| b == b'\n') {
                Some(i) => (&rest[..=i], true),
                None => (rest, false),
            };
            rest = &rest[line.len()..];
            if self.at == At::Start {
                self.at = match hides(line) {
                    Some(true) => At::Hidden,
                    None if !complete => {
                        // too short yet to tell
                        self.held = line.to_vec();
                        break;
                    }
                    _ => At::Shown,
                };
            }
            if self.at == At::Shown {
                out.extend_from_slice(line);
            }
            if complete {
                self.at = At::Start;
            }
        }
        out
    }
}

/// Reads a file as it grows, copying it into `copy`, until the reader is
/// dropped.
fn follow(path: &Path, from_end: bool, copy: Option<fs::File>) -> io::Result<Output> {
    let file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path)?;
    let mut file = tokio::fs::File::from_std(file);
    let mut copy = copy.map(tokio::fs::File::from_std);
    let mut censor = Censor::default();
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        if from_end && file.seek(io::SeekFrom::End(0)).await.is_err() {
            return;
        }
        let mut buf = vec![0; 8192];
        loop {
            match file.read(&mut buf).await {
                Ok(0) if tx.is_closed() => return,
                Ok(0) => tokio::time::sleep(Duration::from_millis(150)).await,
                Ok(n) => {
                    if let Some(copy) = copy.as_mut() {
                        let _ = copy.write_all(&censor.pass(&buf[..n])).await;
                        let _ = copy.flush().await;
                    }
                    if tx.send(buf[..n].to_vec()).await.is_err() {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    });
    Ok(rx)
}

/// Waits for a process the service did not start (one taken back after a
/// restart) to end.
pub fn watch(mgr: Arc<crate::session::Manager>, pid: u32, started: u64, name: &'static str) -> oneshot::Receiver<String> {
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        while mgr.launcher().alive(pid, started) {
            if tx.is_closed() {
                return;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let _ = tx.send(format!("{name} stopped"));
    });
    rx
}

/// Simulated openvpn, openconnect, charon and SonicWall tunnel processes.
pub struct Sim {
    /// A charon of someone else's, as far as the simulation goes.
    pub foreign_charon: AtomicU32,
    /// The same for openconnect.
    pub foreign_openconnect: AtomicU32,
    net: Arc<FakeNet>,
    next: AtomicU32,
    live: Mutex<HashMap<u32, SimHandle>>,
    /// The command line of the last openconnect.
    args: Mutex<Vec<String>>,
}

struct SimHandle {
    /// openvpn's management socket, and how to reach it.
    management: Option<(PathBuf, mpsc::Sender<DuplexStream>)>,
    task: tokio::task::JoinHandle<()>,
    iface: String,
    /// The interfaces a charon made, one for each tunnel.
    made: Arc<Mutex<Vec<String>>>,
}

impl Sim {
    pub fn new(net: Arc<FakeNet>) -> Arc<Self> {
        Arc::new(Self {
            foreign_charon: AtomicU32::new(0),
            foreign_openconnect: AtomicU32::new(0),
            net,
            next: AtomicU32::new(0),
            live: Mutex::new(HashMap::new()),
            args: Mutex::default(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u32, SimHandle>> {
        self.live.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A pid far above real ones, so that none is ever taken for one, and
    /// the simulation's address.
    fn next(&self) -> (u32, u32, std::net::Ipv4Addr) {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        (4_000_000 + n, n, std::net::Ipv4Addr::new(10, 99, (n % 250) as u8, 2))
    }

    fn launch(self: &Arc<Self>, socket: &Path) -> Launched {
        let (pid, n, local) = self.next();
        let iface = format!("utun{}", 100 + n % 900);
        let (clients, rx) = mpsc::channel(1);
        let (tx, exited) = oneshot::channel();
        let me = self.clone();
        let name = iface.clone();
        let task = tokio::spawn(async move {
            let why = simulate(rx, &me.net, &name, local).await;
            me.end(pid);
            let _ = tx.send(why);
        });
        self.lock().insert(pid, SimHandle { management: Some((socket.to_owned(), clients)), task, iface, made: Arc::default() });
        Launched { pid, started: 1, exited }
    }

    /// How many of its programs run.
    #[cfg(test)]
    pub fn running(&self) -> usize {
        self.lock().len()
    }

    #[cfg(test)]
    pub fn last_args(&self) -> Vec<String> {
        self.args.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The nonce of the hook a command line names, as the real openconnect
    /// passes it to the hook it runs.
    fn nonce_of(&self, args: &[String]) -> String {
        *self.args.lock().unwrap_or_else(|e| e.into_inner()) = args.to_vec();
        let script = args.iter().find_map(|a| a.strip_prefix("--script=")).map(str::to_owned);
        let script = script.or_else(|| args.iter().skip_while(|a| *a != "--script").nth(1).cloned());
        script.and_then(|s| s.rsplit(' ').next().map(str::to_owned)).unwrap_or_default()
    }

    fn launch_forti(self: &Arc<Self>, args: &[String]) -> Talking {
        let (pid, n, _) = self.next();
        let iface = format!("utun{}", 100 + n % 900);
        let local = std::net::Ipv4Addr::new(10, 98, (n % 250) as u8, 2);
        let nonce = self.nonce_of(args);
        let (ours, theirs) = tokio::io::duplex(4096);
        let (out, output) = mpsc::channel(64);
        let (tx, exited) = oneshot::channel();
        let me = self.clone();
        let name = iface.clone();
        let task = tokio::spawn(async move {
            let why = simulate_forti(theirs, out, &me.net, &name, local, &nonce).await;
            me.end(pid);
            let _ = tx.send(why);
        });
        self.lock().insert(pid, SimHandle { management: None, task, iface, made: Arc::default() });
        Talking { launched: Launched { pid, started: 1, exited }, input: Box::new(ours), output }
    }

    fn launch_sonicwall(self: &Arc<Self>) -> Talking {
        let (pid, n, _) = self.next();
        let iface = format!("ppp{}", n % 900);
        let local = std::net::Ipv4Addr::new(10, 97, (n % 250) as u8, 2);
        let (ours, theirs) = tokio::io::duplex(4096);
        let (out, output) = mpsc::channel(64);
        let (tx, exited) = oneshot::channel();
        let me = self.clone();
        let name = iface.clone();
        let task = tokio::spawn(async move {
            let why = simulate_sonicwall(theirs, out, &me.net, &name, local).await;
            me.end(pid);
            let _ = tx.send(why);
        });
        self.lock().insert(pid, SimHandle { management: None, task, iface, made: Arc::default() });
        Talking { launched: Launched { pid, started: 1, exited }, input: Box::new(ours), output }
    }

    fn launch_openconnect(self: &Arc<Self>, args: &[String]) -> Talking {
        let (pid, n, _) = self.next();
        let iface = format!("utun{}", 100 + n % 900);
        let local = std::net::Ipv4Addr::new(10, 96, (n % 250) as u8, 2);
        let nonce = self.nonce_of(args);
        let (ours, theirs) = tokio::io::duplex(4096);
        let (out, output) = mpsc::channel(64);
        let (tx, exited) = oneshot::channel();
        let me = self.clone();
        let name = iface.clone();
        let task = tokio::spawn(async move {
            let why = simulate_openconnect(theirs, out, &me.net, &name, local, &nonce).await;
            me.end(pid);
            let _ = tx.send(why);
        });
        self.lock().insert(pid, SimHandle { management: None, task, iface, made: Arc::default() });
        Talking { launched: Launched { pid, started: 1, exited }, input: Box::new(ours), output }
    }

    /// On Linux the configuration leaves the tunnels' addresses to the
    /// service.
    fn launch_charon(self: &Arc<Self>, socket: &Path, config: &Path, otp: &Path) -> Logging {
        let (pid, n, _) = self.next();
        let conf = fs::read_to_string(config).unwrap_or_default();
        let xfrm = conf.lines().any(|l| l.trim() == "install_virtual_ip = no");
        let made = Arc::new(Mutex::new(Vec::new()));
        let (clients, rx) = mpsc::channel(4);
        let (out, output) = mpsc::channel(64);
        let (tx, exited) = oneshot::channel();
        let charon = crate::simcharon::Charon::new(out, self.net.clone(), xfrm, n, otp, made.clone());
        let me = self.clone();
        let task = tokio::spawn(async move {
            let why = charon.run(rx).await;
            me.end(pid);
            let _ = tx.send(why);
        });
        let handle = SimHandle { management: Some((socket.to_owned(), clients)), task, iface: String::new(), made };
        self.lock().insert(pid, handle);
        Logging { launched: Launched { pid, started: 1, exited }, output }
    }

    async fn connect(&self, socket: &Path) -> io::Result<DuplexStream> {
        let clients = self
            .lock()
            .values()
            .find_map(|h| h.management.as_ref().filter(|(s, _)| s == socket).map(|(_, c)| c.clone()));
        let clients = clients.ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        clients.send(theirs).await.map_err(|_| io::Error::from(io::ErrorKind::ConnectionRefused))?;
        Ok(ours)
    }

    /// As the kernel does: the interface goes, and every route through it.
    fn end(&self, pid: u32) {
        if let Some(h) = self.lock().remove(&pid) {
            let mut state = self.net.state();
            let made = std::mem::take(&mut *h.made.lock().unwrap_or_else(|e| e.into_inner()));
            let gone = |name: &String| *name == h.iface || made.contains(name);
            state.interfaces.retain(|i| !gone(&i.name));
            state.table.routes.retain(|r| !gone(&r.iface));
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

/// One simulated openconnect for a FortiGate. The password "wrong" is
/// refused, and it asks for another; "code" makes it ask for a one-time
/// code, which must be "123456"; "options" logs in to a gateway that then
/// gives no configuration for the tunnel; "all" meets a gateway that names no
/// network, so that everything goes to it; "expires" connects, then finds
/// its session gone as it reconnects.
async fn simulate_forti(
    input: DuplexStream,
    out: mpsc::Sender<Vec<u8>>,
    net: &FakeNet,
    iface: &str,
    local: std::net::Ipv4Addr,
    nonce: &str,
) -> String {
    use tunneldeck_core::openconnect::hook;
    let say = |s: String| {
        let out = out.clone();
        async move { out.send(s.into_bytes()).await.is_ok() }
    };
    let stopped = || "openconnect stopped with status 1".to_owned();
    let mut lines = BufReader::new(input).lines();
    // read as its options are, before anything else
    let Ok(Some(password)) = lines.next_line().await else { return stopped() };
    const HOST: &str = "https://vpn.example.com:10443";
    const REFUSED: &str = "Got HTTP response: HTTP/1.1 405 Method Not Allowed\nInvalid credentials; try again.\n";
    const NO_INPUT: &str = "\n***\nUser input required in non-interactive mode\nFailed to complete authentication\n";
    say(format!("GET {HOST}/\nConnected to 198.51.100.8:10443\nSSL negotiation with vpn.example.com\n")).await;
    say("Server certificate verify failed: signer not found\n".into()).await;
    say("Connected to HTTPS on vpn.example.com with ciphersuite (TLS1.3)\n".into()).await;
    say(format!("POST {HOST}/remote/logincheck\n")).await;
    if password == "wrong" {
        say(format!("{REFUSED}Password: ")).await;
        let _ = lines.next_line().await;
        say(NO_INPUT.into()).await;
        return stopped();
    }
    if password == "options" {
        say(format!("GET {HOST}/remote/fortisslvpn_xml?dual_stack=1\n")).await;
        say("Got HTTP response: HTTP/1.1 403 Forbidden\n".into()).await;
        say("Fortinet server is rejecting request for connection options. This\n".into()).await;
        say("has been observed after reconnection in some cases. Please report to\n".into()).await;
        say("Creating SSL connection failed\nCookie was rejected by server; exiting.\n".into()).await;
        return "openconnect stopped with status 2".into();
    }
    if password == "code" {
        say("Code: ".into()).await;
        let Ok(Some(code)) = lines.next_line().await else { return stopped() };
        say(format!("\nPOST {HOST}/remote/logincheck\n")).await;
        if code != "123456" {
            say(format!("{REFUSED}Code: ")).await;
            let _ = lines.next_line().await;
            say(NO_INPUT.into()).await;
            return stopped();
        }
    }
    let env = |reason: &str| {
        let mut pairs = vec![
            ("reason", reason.to_owned()),
            ("TUNDEV", iface.to_owned()),
            ("VPNGATEWAY", "198.51.100.8".to_owned()),
            ("INTERNAL_IP4_ADDRESS", local.to_string()),
            ("INTERNAL_IP4_NETMASK", "255.255.255.255".to_owned()),
            ("INTERNAL_IP4_DNS", "10.98.0.53".to_owned()),
            ("CISCO_DEF_DOMAIN", "sim.example".to_owned()),
        ];
        if password != "all" {
            pairs.push(("CISCO_SPLIT_INC", "1".to_owned()));
            pairs.push(("CISCO_SPLIT_INC_0_ADDR", "10.98.0.0".to_owned()));
            pairs.push(("CISCO_SPLIT_INC_0_MASKLEN", "16".to_owned()));
        }
        hook::line(nonce, pairs.into_iter().map(|(k, v)| (k.to_owned(), v)))
    };
    say(format!("GET {HOST}/remote/fortisslvpn_xml?dual_stack=1\nDTLS is enabled on port 10443\n")).await;
    say(format!("Got Legacy IP address {local}\nGot search domain sim.example\n")).await;
    say("Got IPv4 DNS server 10.98.0.53\n".into()).await;
    // as openconnect makes it, before it runs its script
    {
        let mut state = net.state();
        state.interfaces.retain(|i| i.name != iface);
        state.interfaces.push(Interface { name: iface.into(), ipv4: Vec::new() });
    }
    say(env("connect")).await;
    say(format!("Configured as {local}, with SSL connected and DTLS in progress\n")).await;
    if password == "expires" {
        tokio::time::sleep(Duration::from_millis(300)).await;
        say(format!("SSL read error: Error in the pull function.; reconnecting.\n{}", env("attempt-reconnect"))).await;
        say(format!("Cookie is no longer valid, ending session\n{}", env("disconnect"))).await;
        return stopped();
    }
    // until it is stopped, which ends this task
    std::future::pending().await
}

/// One simulated SonicWall tunnel. The password "wrong" is refused and
/// "unbound" has no authenticator app; "code" makes the gateway ask for a
/// code, which must be "123456" by the second try; "selfsigned" meets a
/// certificate that only the profile can trust.
async fn simulate_sonicwall(
    input: DuplexStream,
    out: mpsc::Sender<Vec<u8>>,
    net: &FakeNet,
    iface: &str,
    local: std::net::Ipv4Addr,
) -> String {
    use tunneldeck_core::sonicwall::login::CodeKind;
    use tunneldeck_core::sonicwall::output::Line;
    let say = |line: Line| {
        let out = out.clone();
        async move { out.send(format!("{line}\n").into_bytes()).await.is_ok() }
    };
    let stopped = || "the SonicWall tunnel stopped with status 1".to_owned();
    let mut lines = BufReader::new(input).lines();
    let Ok(Some(start)) = lines.next_line().await else { return stopped() };
    let Ok(Some(password)) = lines.next_line().await else { return stopped() };
    let trusts = start.contains("trusted_certs");
    if password == "selfsigned" && !trusts {
        say(Line::Untrusted("ab".repeat(32))).await;
        return stopped();
    }
    say(Line::Login).await;
    match password.as_str() {
        "wrong" => {
            say(Line::Refused("Login failed - Incorrect username/password".into())).await;
            return stopped();
        }
        "unbound" => {
            say(Line::Unbound).await;
            return stopped();
        }
        "code" => {
            let mut prompt = "Enter the code of your authenticator app";
            for attempt in 0.. {
                say(Line::Code { kind: CodeKind::Totp, prompt: Some(prompt.into()) }).await;
                let Ok(Some(code)) = lines.next_line().await else { return stopped() };
                if code == "123456" {
                    break;
                }
                if attempt == 1 {
                    say(Line::Refused("Incorrect code".into())).await;
                    return stopped();
                }
                prompt = "Incorrect code";
            }
        }
        _ => {}
    }
    let pushed = tunneldeck_core::openvpn::push::Pushed {
        routes: vec!["10.97.0.0/16".parse().expect("a network")],
        dns: vec![std::net::Ipv4Addr::new(10, 97, 0, 53)],
        domains: vec!["sim.example".into()],
        redirect_gateway: false,
    };
    say(Line::Offer(pushed)).await;
    {
        let mut state = net.state();
        state.interfaces.retain(|i| i.name != iface);
        state.interfaces.push(Interface { name: iface.into(), ipv4: vec![local] });
    }
    say(Line::Address(local)).await;
    // until it is stopped, which ends this task
    std::future::pending().await
}

/// One simulated openconnect. The cookie "stale" is refused at once;
/// "expires" connects, then the gateway takes the session back as a
/// reconnection finds it expired; "maxtime" connects, then the gateway ends
/// it at the login's time limit.
async fn simulate_openconnect(
    input: DuplexStream,
    out: mpsc::Sender<Vec<u8>>,
    net: &FakeNet,
    iface: &str,
    local: std::net::Ipv4Addr,
    nonce: &str,
) -> String {
    use tunneldeck_core::openconnect::hook;
    let say = |s: String| {
        let out = out.clone();
        async move { out.send(s.into_bytes()).await.is_ok() }
    };
    let env = |reason: &str| {
        let pairs = [
            ("reason", reason.to_owned()),
            ("TUNDEV", iface.to_owned()),
            ("VPNGATEWAY", "198.51.100.7".to_owned()),
            ("INTERNAL_IP4_ADDRESS", local.to_string()),
            ("INTERNAL_IP4_NETMASK", "255.255.240.0".to_owned()),
            ("INTERNAL_IP4_DNS", "10.96.0.53".to_owned()),
            ("CISCO_DEF_DOMAIN", "sim.example".to_owned()),
            ("CISCO_SPLIT_INC", "1".to_owned()),
            ("CISCO_SPLIT_INC_0_ADDR", "10.96.0.0".to_owned()),
            ("CISCO_SPLIT_INC_0_MASKLEN", "16".to_owned()),
        ];
        hook::line(nonce, pairs.map(|(k, v)| (k.to_owned(), v)))
    };
    let mut lines = BufReader::new(input).lines();
    let Ok(Some(cookie)) = lines.next_line().await else { return "openconnect stopped with status 1".into() };
    say("Connected to 198.51.100.7:443\nSSL negotiation with vpn.example.com\n".into()).await;
    if cookie == "stale" {
        say("Got inappropriate HTTP CONNECT response: HTTP/1.1 401 Unauthorized\nCookie was rejected by server; exiting.\n".into()).await;
        return "openconnect stopped with status 2".into();
    }
    say("Got CONNECT response: HTTP/1.1 200 OK\nCSTP connected. DPD 30, Keepalive 20\n".into()).await;
    say(format!("Connected as {local}, using SSL, with DTLS in progress\n")).await;
    // as openconnect makes it, before it runs its script
    {
        let mut state = net.state();
        state.interfaces.retain(|i| i.name != iface);
        state.interfaces.push(Interface { name: iface.into(), ipv4: Vec::new() });
    }
    say(env("connect")).await;
    if cookie == "expires" {
        tokio::time::sleep(Duration::from_millis(300)).await;
        say(format!("SSL read error: Error in the pull function.; reconnecting.\n{}", env("attempt-reconnect"))).await;
        say(format!("Cookie is no longer valid, ending session\n{}", env("disconnect"))).await;
        return "openconnect stopped with status 1".into();
    }
    if cookie == "maxtime" {
        tokio::time::sleep(Duration::from_millis(300)).await;
        say("Received server disconnect: b0 'Max time exceeded'\nSend BYE packet: Server request\n".into()).await;
        say(format!("{}Session terminated by server; exiting.\n", env("disconnect"))).await;
        return "openconnect stopped with status 1".into();
    }
    // until it is stopped, which ends this task
    std::future::pending().await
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
    fn keeps_the_hooks_lines_out_of_the_log() {
        let mut c = Censor::default();
        let hook = format!("{} 00ff {{\"reason\":\"connect\"}}\n", tunneldeck_core::openconnect::hook::MARK);
        let text = format!("Connected\n{hook}Configured\n");
        assert_eq!(c.pass(text.as_bytes()), b"Connected\nConfigured\n");
        // cut anywhere, even inside the mark
        let mut out = Vec::new();
        for piece in text.as_bytes().chunks(3) {
            out.extend(c.pass(piece));
        }
        assert_eq!(out, b"Connected\nConfigured\n");
        // a prompt with no line end yet shows at once; the mark counts only at a line's start
        assert_eq!(c.pass(b"Token: "), b"Token: ");
        assert_eq!(c.pass(hook.as_bytes()), hook.as_bytes());
        assert_eq!(c.pass(b"TUNNEL"), b"");
        assert_eq!(c.pass(b"S up\n"), b"TUNNELS up\n");
    }

    #[test]
    fn keeps_a_fortigates_heartbeats_out_of_the_log() {
        let text = "Configured as 10.70.3.4\n\
                    Unexpected pre-PPP packet header for encap 5.\n\
                    < 0000:  00 13 47 46 74 79 70 65  00 68 65 61 72 74 62 65  |..GFtype.heartbe|\n\
                    < 0010:  61 74 00                                          |at.|\n\
                    <\n< html>\nUnexpected end\nLogout successful.\n";
        let kept = b"Configured as 10.70.3.4\n<\n< html>\nUnexpected end\nLogout successful.\n";
        assert_eq!(Censor::default().pass(text.as_bytes()), kept);
        for size in 1..9 {
            let mut c = Censor::default();
            let out: Vec<u8> = text.as_bytes().chunks(size).flat_map(|piece| c.pass(piece)).collect();
            assert_eq!(out, kept, "in pieces of {size}");
        }
        // a prompt still shows at once
        assert_eq!(Censor::default().pass(b"Code: "), b"Code: ");
    }

    #[test]
    fn command_line() {
        let spec = Spec {
            dir: Path::new("/run/x"),
            config: Path::new("config.ovpn"),
            socket: Path::new("/run/s/acme.sock"),
            log: Path::new("/log"),
            log_owner: None,
            output: Path::new("/run/x/output"),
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
