//! The one charon every IPsec session shares.
//!
//! The system takes one charon at a time (its pid file, the IKE ports), so
//! the first IPsec session starts it and the last one to leave stops it.
//! Each session has its own VICI connection, and its connections their own
//! names there. What charon logs comes in one stream, each line with the
//! name of the connection it is about, and is handed to that connection's
//! session and copied to its log.
//!
//! Two things charon cannot tell apart are kept apart here. The one-time
//! code is read from one file, whoever asked for it: logins go one at a
//! time, the others wait their turn. And a secret is found by a name (the
//! identity for the pre-shared key, the user name for the password): two
//! sessions with the same name and another secret do not run together.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::time::{sleep, timeout};
use tunneldeck_core::ipsec::config::{self as ipsec_config, Platform};
use tunneldeck_core::ipsec::output as ipsec_out;
use tunneldeck_core::secret::Secret;
use tunneldeck_core::vici::Message;

use super::{Manager, STOPPING, ipsec, write_private};
use crate::launch::{self, Output, Spec};
use crate::layout::private_dir;
use crate::vici::Client;

/// For what charon logged last to reach the sessions, once it has ended.
const LAST_WORDS: Duration = Duration::from_millis(700);

/// Whose secrets a session loads: charon finds them by these names.
pub(super) struct Who {
    pub identity: String,
    pub psk: Secret,
    pub username: String,
    pub password: Secret,
}

struct Member {
    /// As people know it.
    name: String,
    /// Its connections in charon.
    conns: Vec<String>,
    /// Its place: on Linux, the number of its interface.
    slot: u8,
    /// Unknown for one taken back after a restart of the service.
    who: Option<Who>,
    /// Where its lines go, once it has joined.
    lines: Option<mpsc::Sender<Vec<u8>>>,
    log: Option<fs::File>,
}

struct Process {
    pid: u32,
    started: u64,
    /// Why it ended, once it has.
    exited: watch::Receiver<Option<String>>,
}

#[derive(Default)]
struct State {
    members: BTreeMap<String, Member>,
    process: Option<Process>,
    /// The charon being stopped: the next one waits for it to be gone.
    last: Option<(u32, watch::Receiver<Option<String>>)>,
    /// The session logging in, which gets the lines that name no connection.
    login: Option<String>,
    /// The connections of a session that left while charon waited for its
    /// code, and who to tell when charon says something of them again: it
    /// is done waiting then.
    left: Option<(Vec<String>, Arc<Notify>)>,
    /// The connections of the sessions that left this charon: what it
    /// still says of them is nobody's.
    gone: Vec<String>,
}

pub(super) struct Charons {
    state: Mutex<State>,
    gate: Arc<Semaphore>,
}

/// What a session gets of the charon it joined.
pub(super) struct Joined {
    pub pid: u32,
    pub started: u64,
    pub output: Output,
    pub exited: oneshot::Receiver<String>,
}

/// The turn to log in. Let go once the tunnel is up or the attempt is over.
pub(super) struct Login {
    mgr: Arc<Manager>,
    id: String,
    _turn: OwnedSemaphorePermit,
}

impl Drop for Login {
    fn drop(&mut self) {
        let mut state = self.mgr.charon.lock();
        if state.login.as_deref() == Some(&self.id) {
            state.login = None;
        }
    }
}

/// How many names of sessions that left are remembered.
const GONE: usize = 32;

/// Whose name a line with no connection of its own carries.
enum Named {
    Member(String),
    Gone,
    Nobody,
}

fn named(line: &str, state: &State) -> Named {
    let mut gone = false;
    for word in line.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))) {
        // a secret is named after its connection: `<id>-psk`
        let conn = ["-psk", "-xauth", "-eap"].iter().find_map(|end| word.strip_suffix(end)).unwrap_or(word);
        if conn.is_empty() {
            continue;
        }
        if let Some((id, _)) = state.members.iter().find(|(id, m)| id.as_str() == conn || m.conns.iter().any(|c| c == conn)) {
            return Named::Member(id.clone());
        }
        gone |= state.gone.iter().any(|c| c == conn);
    }
    if gone { Named::Gone } else { Named::Nobody }
}

impl Charons {
    pub(super) fn new() -> Self {
        Self { state: Mutex::default(), gate: Arc::new(Semaphore::new(1)) }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The service's own charon, when it runs.
    pub(super) fn pid(&self) -> Option<u32> {
        self.lock().process.as_ref().map(|p| p.pid)
    }

    /// That one, and the one being stopped while it is not gone yet.
    pub(super) fn ours(&self) -> Vec<u32> {
        let state = self.lock();
        let last = state.last.as_ref().filter(|(_, ended)| ended.borrow().is_none()).map(|(pid, _)| *pid);
        state.process.as_ref().map(|p| p.pid).into_iter().chain(last).collect()
    }

    /// A place for a session among those that share charon, or why it
    /// cannot run next to one of them. `slot` is the place it had, for one
    /// taken back.
    pub(super) fn reserve(&self, id: &str, name: &str, conns: Vec<String>, who: Option<Who>, slot: Option<u8>) -> Result<u8, String> {
        let mut state = self.lock();
        for (_, other) in state.members.iter().filter(|(other, _)| other.as_str() != id) {
            if other.conns.iter().any(|c| conns.contains(c)) {
                return Err(format!("{} is connected over IPsec under a name this connection would take too: one of the two at a time", other.name));
            }
            let (Some(mine), Some(theirs)) = (&who, &other.who) else { continue };
            if mine.identity == theirs.identity && mine.psk != theirs.psk {
                return Err(format!(
                    "{} is connected over IPsec with the same identity and another pre-shared key: one of the two at a time",
                    other.name
                ));
            }
            if mine.username == theirs.username && mine.password != theirs.password {
                return Err(format!(
                    "{} is connected over IPsec with the same user name and another password: one of the two at a time",
                    other.name
                ));
            }
        }
        state.gone.retain(|c| !conns.contains(c));
        let taken: Vec<u8> = state.members.iter().filter(|(other, _)| other.as_str() != id).map(|(_, m)| m.slot).collect();
        let slot = match slot {
            Some(slot) if !taken.contains(&slot) => slot,
            Some(slot) => return Err(format!("the place {slot} is another IPsec connection's")),
            None => (0..=u8::MAX).find(|s| !taken.contains(s)).ok_or("too many IPsec connections")?,
        };
        state.members.insert(id.to_owned(), Member { name: name.to_owned(), conns, slot, who, lines: None, log: None });
        Ok(slot)
    }

    /// Lets the session's place go. When it was the last one and charon
    /// still runs, returns the charon to stop.
    pub(super) fn release(&self, id: &str) -> Option<(u32, u64)> {
        let mut state = self.lock();
        let member = state.members.remove(id)?;
        if !state.members.is_empty() {
            state.gone.extend(member.conns);
            let extra = state.gone.len().saturating_sub(GONE);
            state.gone.drain(..extra);
            return None;
        }
        state.gone.clear();
        let process = state.process.take()?;
        state.last = Some((process.pid, process.exited.clone()));
        Some((process.pid, process.started))
    }

    /// Waits for the session's turn to log in.
    pub(super) async fn login(mgr: &Arc<Manager>, id: &str) -> Login {
        let turn = mgr.charon.gate.clone().acquire_owned().await.expect("the gate is never closed");
        mgr.charon.lock().login = Some(id.to_owned());
        Login { mgr: mgr.clone(), id: id.to_owned(), _turn: turn }
    }

    /// Whether another session is logging in: this one would wait.
    pub(super) fn busy(&self) -> bool {
        self.gate.available_permits() == 0
    }

    /// The running charon for a session that has its place, started if
    /// there is none. `log` is the session's own.
    pub(super) async fn join(mgr: &Arc<Manager>, id: &str, log: Option<fs::File>) -> Result<Joined, String> {
        // one being stopped holds the pid file and the ports until it is gone
        let last = mgr.charon.lock().last.clone();
        if let Some((_, mut last)) = last {
            let _ = timeout(STOPPING + Duration::from_secs(5), last.wait_for(Option::is_some)).await;
        }
        let (lines, output) = mpsc::channel(256);
        let (pid, started, exited, out) = {
            let mut state = mgr.charon.lock();
            state.last = None;
            if !state.members.contains_key(id) {
                return Err("the connection lost its place among the IPsec ones".into());
            }
            let out = match &state.process {
                Some(p) if mgr.launcher.alive(p.pid, p.started) => None,
                _ => {
                    let (process, out) = Self::launch(mgr)?;
                    state.process = Some(process);
                    Some(out)
                }
            };
            let member = state.members.get_mut(id).expect("checked above");
            member.lines = Some(lines);
            member.log = log;
            let process = state.process.as_ref().expect("set above");
            (process.pid, process.started, process.exited.clone(), out)
        };
        if let Some(out) = out {
            tokio::spawn(Self::hand_out(mgr.clone(), pid, out));
        }
        Ok(Joined { pid, started, output, exited: Self::end_of(exited) })
    }

    /// The same for a session taken back after a restart of the service:
    /// the charon that ran then, when it still does.
    pub(super) fn adopt(mgr: &Arc<Manager>, id: &str, pid: u32, started: u64, log: Option<fs::File>) -> Result<Joined, String> {
        let (lines, output) = mpsc::channel(256);
        let (exited, out) = {
            let mut state = mgr.charon.lock();
            if !state.members.contains_key(id) {
                return Err("the connection lost its place among the IPsec ones".into());
            }
            let out = match &state.process {
                Some(p) if (p.pid, p.started) == (pid, started) => None,
                Some(_) => return Err("the tunnel is of a charon that is gone".into()),
                None => {
                    let (tx, exited) = watch::channel(None);
                    let mut gone = launch::watch(mgr.clone(), pid, started, "charon");
                    let watcher = mgr.clone();
                    tokio::spawn(async move {
                        let why = (&mut gone).await.unwrap_or_else(|_| "charon ended".into());
                        watcher.charon.ended(pid, why, &tx).await;
                    });
                    state.process = Some(Process { pid, started, exited });
                    // the tunnel matters more than its log
                    let out = mgr.launcher.follow_charon(&mgr.layout.shared_charon().output).unwrap_or_else(|_| launch::silent());
                    Some(out)
                }
            };
            let member = state.members.get_mut(id).expect("checked above");
            member.lines = Some(lines);
            member.log = log;
            (state.process.as_ref().expect("set above").exited.clone(), out)
        };
        if let Some(out) = out {
            tokio::spawn(Self::hand_out(mgr.clone(), pid, out));
        }
        Ok(Joined { pid, started, output, exited: Self::end_of(exited) })
    }

    /// Starts charon. Under the lock: no session may think there is none.
    fn launch(mgr: &Arc<Manager>) -> Result<(Process, Output), String> {
        let files = mgr.layout.shared_charon();
        private_dir(&files.dir).map_err(|e| format!("{}: {e}", files.dir.display()))?;
        // the interface's id is each connection's: the configuration has none
        let conf = ipsec_config::strongswan_conf(&files.vici, Platform::here(0)).map_err(|e| e.to_string())?;
        for path in [&files.conf, &files.vici] {
            // one a crash left
            let _ = fs::remove_file(path);
        }
        write_private(&files.conf, conf.as_bytes()).map_err(|e| format!("{}: {e}", files.conf.display()))?;
        let spec = Spec {
            dir: &files.dir,
            config: &files.conf,
            socket: &files.vici,
            log: &files.output,
            log_owner: None,
            output: &files.output,
        };
        let otp = mgr.launcher.otp_file(&mgr.layout);
        let launched = mgr.launcher.launch_charon(&spec, &otp).map_err(|e| format!("cannot start charon: {e}"))?;
        let (pid, started) = (launched.launched.pid, launched.launched.started);
        let (tx, exited) = watch::channel(None);
        let watcher = mgr.clone();
        tokio::spawn(async move {
            let why = launched.launched.exited.await.unwrap_or_else(|_| "charon ended".into());
            watcher.charon.ended(pid, why, &tx).await;
        });
        Ok((Process { pid, started, exited }, launched.output))
    }

    /// charon is gone: its sessions hear of it, then lose their lines once
    /// the last ones had the time to come.
    async fn ended(&self, pid: u32, why: String, tx: &watch::Sender<Option<String>>) {
        {
            let mut state = self.lock();
            if state.process.as_ref().is_some_and(|p| p.pid == pid) {
                state.process = None;
            }
        }
        tx.send_replace(Some(why));
        sleep(LAST_WORDS).await;
        let mut state = self.lock();
        // not those of a charon started since
        if state.process.is_none() {
            for member in state.members.values_mut() {
                member.lines = None;
                member.log = None;
            }
        }
    }

    /// Why charon ended, for one session.
    fn ended_for(mut exited: watch::Receiver<Option<String>>, tx: oneshot::Sender<String>) {
        tokio::spawn(async move {
            let mut tx = tx;
            let why = tokio::select! {
                _ = tx.closed() => return,
                why = exited.wait_for(Option::is_some) => why.ok().and_then(|w| w.clone()),
            };
            let _ = tx.send(why.unwrap_or_else(|| "charon ended".into()));
        });
    }

    fn end_of(exited: watch::Receiver<Option<String>>) -> oneshot::Receiver<String> {
        let (tx, rx) = oneshot::channel();
        Self::ended_for(exited, tx);
        rx
    }

    /// Reads what charon logs for as long as it runs, a line at a time.
    async fn hand_out(mgr: Arc<Manager>, pid: u32, mut out: Output) {
        let mut partial = Vec::new();
        loop {
            let chunk = tokio::select! {
                chunk = out.recv() => chunk,
                _ = sleep(Duration::from_secs(2)) => {
                    // a reader of a file never ends by itself
                    let state = mgr.charon.lock();
                    let ours = state.process.as_ref().is_some_and(|p| p.pid == pid);
                    let heard = state.members.values().any(|m| m.lines.is_some());
                    if ours || heard { continue } else { return }
                }
            };
            let Some(bytes) = chunk else { return };
            partial.extend_from_slice(&bytes);
            while let Some(i) = partial.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = partial.drain(..=i).collect();
                let to = mgr.charon.whose(&line);
                if let Some(to) = to {
                    let _ = to.send(line).await;
                }
            }
            // a line with no end would grow for ever
            if partial.len() > 64 * 1024 {
                partial.clear();
            }
        }
    }

    /// The session a line is for: its connection's, or else the one logging
    /// in, or else the only one there is. Copied to that session's log.
    fn whose(&self, line: &[u8]) -> Option<mpsc::Sender<Vec<u8>>> {
        let text = String::from_utf8_lossy(line);
        let conn = ipsec_out::conn(&text);
        let mut state = self.lock();
        if let (Some(conn), Some((conns, done))) = (conn, &state.left)
            && conns.iter().any(|c| c == conn)
        {
            done.notify_one();
        }
        let id = match conn {
            Some(conn) => state.members.iter().find(|(_, m)| m.conns.iter().any(|c| c == conn)).map(|(id, _)| id.clone()),
            // what it says of a name (a connection or a secret loaded,
            // removed, started) is that session's, whoever is logging in
            None => match named(&text, &state) {
                Named::Member(id) => Some(id),
                Named::Gone => None,
                Named::Nobody => match (&state.login, state.members.len()) {
                    (Some(id), _) => Some(id.clone()),
                    (None, 1) => state.members.keys().next().cloned(),
                    _ => None,
                },
            },
        }?;
        let member = state.members.get_mut(&id)?;
        if let Some(log) = member.log.as_mut() {
            let _ = log.write_all(line);
        }
        member.lines.clone()
    }

    /// Ends what a session left in charon when it could not be asked to
    /// (charon was waiting for a one-time code): the login it was in, should
    /// it have gone through after all.
    async fn sweep(mgr: &Arc<Manager>, conns: &[String]) {
        let Ok(io) = mgr.launcher.connect(&mgr.layout.shared_charon().vici).await else { return };
        let mut vici = Client::new(io);
        for conn in conns {
            let request = Message::new().with("ike", conn.as_str()).with("timeout", "3000");
            let _ = vici.command("terminate", request).await;
        }
    }

    /// Keeps the turn to log in while charon still waits for the code of a
    /// session that left: it reads the code's file for whoever comes next.
    /// It is done waiting once it says something of that session's
    /// connections again, or after `wait` at the latest.
    pub(super) fn hold(mgr: &Arc<Manager>, login: Login, conns: Vec<String>, wait: Duration) {
        let mgr = mgr.clone();
        let done = Arc::new(Notify::new());
        mgr.charon.lock().left = Some((conns.clone(), done.clone()));
        tokio::spawn(async move {
            let pid = mgr.charon.pid();
            let until = tokio::time::Instant::now() + wait;
            while tokio::time::Instant::now() < until && pid.is_some() && mgr.charon.pid() == pid {
                tokio::select! {
                    _ = done.notified() => break,
                    _ = sleep(Duration::from_millis(500)) => {}
                }
            }
            mgr.charon.lock().left = None;
            if pid.is_some() && mgr.charon.pid() == pid {
                Self::sweep(&mgr, &conns).await;
            }
            drop(login);
        });
    }

    /// Stops a charon no session is left on, and removes its files.
    pub(super) async fn stop(mgr: &Arc<Manager>, pid: u32, started: u64) {
        mgr.launcher.terminate(pid, started);
        let deadline = tokio::time::Instant::now() + STOPPING;
        while mgr.launcher.alive(pid, started) {
            if tokio::time::Instant::now() >= deadline {
                eprintln!("charon did not stop, killing it");
                mgr.launcher.kill(pid, started);
                sleep(Duration::from_millis(300)).await;
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
        // unless another was started meanwhile: the files are its own then
        if mgr.charon.lock().process.is_none() {
            Self::remove_files(mgr);
        }
    }

    pub(super) fn remove_files(mgr: &Manager) {
        let files = mgr.layout.shared_charon();
        for path in [&files.conf, &files.vici, &files.output] {
            let _ = fs::remove_file(path);
        }
        let _ = fs::remove_dir(&files.dir);
    }
}

/// How this system's charon reaches the kernel for the tunnel in this place.
pub(super) fn platform(slot: u8) -> Platform {
    Platform::here(tunneldeck_core::ipsec::xfrm(slot).1)
}

impl ipsec::Plan {
    /// What charon finds this session's secrets by.
    pub(super) fn who(&self) -> Who {
        Who {
            identity: self.gateway.identity(self.username.expose()).to_owned(),
            psk: self.psk.clone(),
            username: self.username.expose().to_owned(),
            password: self.password.clone(),
        }
    }
}
