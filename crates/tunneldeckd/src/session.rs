//! The connections: one task per session drives its tunnel's program
//! through the management interface and applies the profile's routes and
//! DNS once it is up.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader, WriteHalf};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{MissedTickBehavior, interval, sleep, timeout};
use tunneldeck_core::apply::{self, Action, Routing, Warning};
use tunneldeck_core::forti;
use tunneldeck_core::forti::output::{self as fortiout, Offer, Prompt};
use tunneldeck_core::history::{EndReason, Event, Settings};
use tunneldeck_core::ipc::{ErrorCode, StackRequest};
use tunneldeck_core::openvpn::mgmt::{self, Line, Password, State, StateName};
use tunneldeck_core::openvpn::{config, push};
use tunneldeck_core::profile::Stack;
use tunneldeck_core::secret::Secret;
use tunneldeck_core::session::{SessionInfo, SessionState};
use tunneldeck_core::system::OWN_KEY_PREFIX;
use tunneldeck_core::validate;
use tunneldeck_sys::net::Net;
use zeroize::Zeroizing;

use crate::history::{History, Page};
use crate::journal::{Entry, Journal};
use crate::launch::{self, Input, Io, Launcher, Output, Spec, program};
use crate::layout::{Layout, private_dir};

mod charon;
mod cisco;
mod ipsec;
mod sonicwall;

const MAX_SESSIONS: usize = 16;
/// How often the routes are checked against the system.
const RECONCILE: Duration = Duration::from_secs(3);
/// For openvpn to open its management socket, or charon the one it is told
/// through. Long: the first run after the tools are copied has macOS look at
/// charon and each of its libraries, some 11 s on an Apple silicon Mac.
const STARTUP: Duration = Duration::from_secs(30);
/// For openvpn to stop once asked.
const STOPPING: Duration = Duration::from_secs(10);
/// For the user to type a one-time code.
const CODE_WAIT: Duration = Duration::from_secs(120);
/// How often the history is told that the service runs, with a tunnel up.
const BEAT: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("{0}")]
    Busy(String),
    #[error("{0}")]
    Refused(String),
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    NotFound(String),
}

impl ConnectError {
    pub fn code(&self) -> ErrorCode {
        match self {
            ConnectError::Busy(_) => ErrorCode::Busy,
            ConnectError::Refused(_) => ErrorCode::Refused,
            ConnectError::Unavailable(_) => ErrorCode::Unavailable,
            ConnectError::NotFound(_) => ErrorCode::NotFound,
        }
    }
}

pub struct Manager {
    net: Arc<dyn Net>,
    launcher: Launcher,
    journal: Journal,
    history: History,
    layout: Layout,
    /// The charon the IPsec sessions share.
    charon: charon::Charons,
    sessions: Mutex<BTreeMap<String, Handle>>,
    generation: AtomicU64,
    /// Counts what clients see change: a session's state, routes, warnings,
    /// or one coming or going. `watch` waits on it.
    changes: watch::Sender<u64>,
}

struct Handle {
    generation: u64,
    info: watch::Receiver<SessionInfo>,
    stop: watch::Sender<bool>,
    /// A one-time code the user typed.
    answer: mpsc::Sender<Secret>,
    /// To let a session go as a crash would, in tests.
    #[cfg_attr(not(test), expect(dead_code))]
    task: tokio::task::AbortHandle,
}

impl Manager {
    pub fn new(net: Arc<dyn Net>, launcher: Launcher, layout: Layout) -> io::Result<Arc<Self>> {
        layout.create()?;
        let journal = Journal::open(&layout.journal())?;
        let history = History::open(&layout.history)?;
        Ok(Arc::new(Self {
            net,
            launcher,
            journal,
            history,
            layout,
            charon: charon::Charons::new(),
            sessions: Mutex::new(BTreeMap::new()),
            generation: AtomicU64::new(0),
            changes: watch::channel(0).0,
        }))
    }

    pub fn launcher(&self) -> &Launcher {
        &self.launcher
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Handle>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn sessions(&self) -> Vec<SessionInfo> {
        self.lock().values().map(|h| h.info.borrow().clone()).collect()
    }

    /// How many changes clients could see so far.
    pub fn changes(&self) -> u64 {
        *self.changes.borrow()
    }

    /// Until the count of changes is not `since` any more, or `limit` passed.
    pub async fn changed_since(&self, since: u64, limit: Duration) {
        let mut changes = self.changes.subscribe();
        let _ = timeout(limit, changes.wait_for(|n| *n != since)).await;
    }

    fn changed(&self) {
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
    }

    pub fn history(&self, from: u64, to: u64) -> Page {
        self.history.read(from, to)
    }

    pub fn history_settings(&self, enabled: Option<bool>, keep_months: Option<u32>) -> Result<Settings, String> {
        self.history.set(enabled, keep_months)
    }

    pub fn clear_history(&self) -> Result<(), String> {
        self.history.clear().map_err(|e| format!("the history could not be erased: {e}"))
    }

    /// For as long as the service runs: notes that it does while a tunnel
    /// is up, and lets go of the months past what is kept.
    pub async fn keep_history(self: Arc<Self>) {
        let mut tick = interval(BEAT);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut beats = 0u32;
        loop {
            tick.tick().await;
            let (live, at) = (!self.lock().is_empty(), tunneldeck_core::session::now());
            let mgr = self.clone();
            let prune = beats.is_multiple_of(60);
            blocking(move || {
                if live {
                    mgr.history.beat(at);
                }
                if prune {
                    mgr.history.prune();
                }
            })
            .await;
            beats = beats.wrapping_add(1);
        }
    }

    pub fn connect(
        self: &Arc<Self>,
        id: String,
        name: String,
        routing: Routing,
        stack: StackRequest,
    ) -> Result<(), ConnectError> {
        let refused = |e: &dyn std::fmt::Display| ConnectError::Refused(e.to_string());
        validate::id(&id).map_err(|e| refused(&e))?;
        if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
            return Err(ConnectError::Refused("the name is empty, too long or has control characters".into()));
        }
        routing.validate().map_err(|e| refused(&e))?;
        let (prepared, kind, dropped, username, password, gateways) = match stack {
            StackRequest::OpenVpn { config: text, username, password } => {
                let sanitized = config::sanitize(text.expose()).map_err(|e| refused(&e))?;
                drop(text);
                if sanitized.needs_auth && (username.is_none() || password.is_none()) {
                    return Err(ConnectError::Refused(
                        "the server asks for a username and password, and none came".into(),
                    ));
                }
                // openvpn tells which of its servers it reached
                let prepared = Prepared::OpenVpn(Zeroizing::new(sanitized.text));
                (prepared, Stack::OpenVpn, sanitized.dropped, username, password, (None, None))
            }
            StackRequest::Forti { gateway, username, password } => {
                let text = gateway.render(username.expose()).map_err(|e| refused(&e))?;
                forti::config::password(password.expose()).map_err(|e| refused(&e))?;
                let host = Some(gateway.host.clone());
                (Prepared::Forti(Zeroizing::new(text)), Stack::Forti, Vec::new(), Some(username), Some(password), (host, None))
            }
            StackRequest::Ipsec { gateway, username, password, psk } => {
                let hosts = (Some(gateway.host.clone()), gateway.host_backup.clone());
                let plan = ipsec::Plan::new(&id, gateway, username, password, psk).map_err(|e| refused(&e))?;
                (Prepared::Ipsec(Box::new(plan)), Stack::Ipsec, Vec::new(), None, None, hosts)
            }
            StackRequest::Cisco { gateway, cookie } => {
                gateway.validate().map_err(|e| refused(&e))?;
                tunneldeck_core::openconnect::cookie(cookie.expose()).map_err(|e| refused(&e))?;
                let host = host_of(&gateway.url);
                (Prepared::Cisco { gateway, cookie }, Stack::Cisco, Vec::new(), None, None, (host, None))
            }
            StackRequest::SonicWall { gateway, username, password, code } => {
                gateway.validate().map_err(|e| refused(&e))?;
                tunneldeck_core::sonicwall::username(username.expose()).map_err(|e| refused(&e))?;
                tunneldeck_core::sonicwall::password(password.expose()).map_err(|e| refused(&e))?;
                if let Some(code) = &code {
                    validate::otp(code.expose()).map_err(|e| refused(&e))?;
                }
                let host = Some(gateway.host.clone());
                let start = crate::nx::Start { gateway, username: username.expose().to_owned() };
                let start = serde_json::to_string(&start).map_err(|e| refused(&e))?;
                let prepared = Prepared::SonicWall { start, code };
                (prepared, Stack::SonicWall, Vec::new(), Some(username), Some(password), (host, None))
            }
        };
        self.launcher.check(kind).map_err(ConnectError::Unavailable)?;

        let mut sessions = self.lock();
        if let Some(h) = sessions.get(&id)
            && !h.info.borrow().state.is_over()
        {
            return Err(ConnectError::Busy(format!("{name} is already connected or busy")));
        }
        // one charon at a time, the system's pid file and IKE ports being
        // what they are: the service's own is shared by its IPsec sessions
        if kind == Stack::Ipsec
            && let Some(pid) = self.launcher.other_charon(&self.charon.ours())
        {
            return Err(ConnectError::Unavailable(format!(
                "another charon is running (pid {pid}), perhaps strongSwan started by a script: stop it first"
            )));
        }
        if kind == Stack::Cisco {
            let ours: Vec<u32> = sessions.values().filter_map(|h| h.info.borrow().pid).collect();
            if let Some(pid) = self.launcher.other_openconnect(&ours) {
                return Err(ConnectError::Unavailable(format!(
                    "another openconnect is running (pid {pid}), perhaps started by a script: stop it first"
                )));
            }
        }
        let live = sessions.values().filter(|h| !h.info.borrow().state.is_over()).count();
        if live >= MAX_SESSIONS {
            return Err(ConnectError::Busy(format!("at most {MAX_SESSIONS} connections at once")));
        }
        // last, once nothing else can turn the connection down: the place
        // is let go when its session ends
        let slot = match &prepared {
            Prepared::Ipsec(plan) => {
                let place = self.charon.reserve(&id, &name, plan.conns(), Some(plan.who()), None);
                Some(place.map_err(ConnectError::Busy)?)
            }
            _ => None,
        };
        let mut info = SessionInfo::new(&id, &name, kind);
        info.discovery = routing.is_discovery();
        info.dropped = dropped;
        let (info_tx, info_rx) = watch::channel(info);
        let (stop_tx, stop_rx) = watch::channel(false);
        let (answer_tx, answer_rx) = mpsc::channel(1);
        let generation = self.generation.fetch_add(1, Ordering::Relaxed);
        let socket = match kind {
            Stack::Forti | Stack::Cisco | Stack::SonicWall => self.layout.session_dir(&id).join("output"),
            Stack::Ipsec => self.layout.shared_charon().vici,
            _ => self.layout.socket(&id),
        };
        let at = tunneldeck_core::session::now();
        let mark = format!("{id}-{at}-{generation}");
        let attempt = Event::Attempt { at, session: mark.clone(), profile: id.clone(), name: name.clone(), stack: kind };
        let entry = Entry {
            socket,
            id: id.clone(),
            name,
            stack: kind,
            pid: None,
            started: None,
            routing,
            applied: Default::default(),
            pushed: None,
            ipsec: None,
            slot,
            nonce: None,
            history: self.history.begin(&attempt).then_some(mark),
        };
        let ends = Ends { info: info_tx, stop: stop_rx, answers: answer_rx };
        let mut session = Session::new(self.clone(), generation, entry, ends, username, password);
        (session.gateway, session.backup_gateway) = gateways;
        // the lock is held until the handle is in: the task cannot remove
        // itself before
        let task = tokio::spawn(session.run(Start::Fresh(prepared))).abort_handle();
        sessions.insert(id, Handle { generation, info: info_rx, stop: stop_tx, answer: answer_tx, task });
        self.changed();
        Ok(())
    }

    /// The one-time code a session asked for.
    pub fn answer(&self, id: &str, code: Secret) -> Result<(), ConnectError> {
        validate::otp(code.expose()).map_err(|e| ConnectError::Refused(e.to_string()))?;
        let sessions = self.lock();
        let Some(handle) = sessions.get(id) else {
            return Err(ConnectError::NotFound(format!("{id} is not connected")));
        };
        if !matches!(handle.info.borrow().state, SessionState::NeedsCode { .. }) {
            return Err(ConnectError::Refused(format!("{id} is not waiting for a code")));
        }
        handle.answer.try_send(code).map_err(|_| ConnectError::Busy("a code is already on its way".into()))
    }

    pub fn disconnect(&self, id: &str) -> Result<(), ConnectError> {
        let mut sessions = self.lock();
        let Some(handle) = sessions.get(id) else {
            return Err(ConnectError::NotFound(format!("{id} is not connected")));
        };
        if handle.info.borrow().state.is_over() {
            // only its reason was left to see
            sessions.remove(id);
            self.changed();
        } else {
            handle.stop.send_replace(true);
        }
        Ok(())
    }

    /// Removes the DNS entries of its own that no session holds: those of
    /// sessions that are over, or that a crash let go of. Nothing of the
    /// scripts' or the system's: their entries are not the service's to
    /// judge. Returns what went, for people.
    pub fn clean(&self) -> Vec<String> {
        let mut live: BTreeSet<String> =
            self.lock().iter().filter(|(_, h)| !h.info.borrow().state.is_over()).map(|(id, _)| id.clone()).collect();
        // one being taken back or wound down still has its journal
        live.extend(self.journal.load_all().into_iter().map(|e| e.id));
        let keys = match self.net.dns_keys() {
            Ok(keys) => keys,
            Err(e) => {
                eprintln!("cleaning: DNS entries could not be read: {e}");
                return Vec::new();
            }
        };
        let mut removed = Vec::new();
        for key in keys {
            let Some(id) = key.service.strip_prefix(OWN_KEY_PREFIX) else { continue };
            if live.contains(id) || validate::id(id).is_err() {
                continue;
            }
            match self.net.execute(&Action::RemoveDns { key: key.service.clone() }) {
                Ok(()) => {
                    eprintln!("cleaning: removed the DNS entry {}", key.service);
                    removed.push(format!("DNS entry {}", key.service));
                }
                Err(e) => eprintln!("cleaning: the DNS entry {} stayed: {e}", key.service),
            }
        }
        if !removed.is_empty() {
            let _ = self.net.execute(&Action::FlushDnsCache);
        }
        removed
    }

    /// Takes back the tunnels a previous run of the service left up, and
    /// undoes what those that ended left behind.
    pub async fn recover(self: &Arc<Self>) {
        let mut taken = BTreeSet::new();
        let shared = self.layout.shared_charon().vici;
        for entry in self.journal.load_all() {
            let mut alive = matches!((entry.pid, entry.started), (Some(p), Some(s)) if self.launcher.alive(p, s));
            if alive && entry.stack == Stack::Ipsec {
                if entry.socket != shared {
                    // from before the IPsec sessions shared one charon: it
                    // holds the ports the shared one needs
                    eprintln!("{}: its charon is a previous version's, ending the tunnel: connect again", entry.id);
                    self.end_process(&entry).await;
                    alive = false;
                } else {
                    let conns = vec![entry.id.clone(), format!("{}-bkp", entry.id)];
                    if let Err(e) = self.charon.reserve(&entry.id, &entry.name, conns, None, entry.slot) {
                        eprintln!("{}: {e}", entry.id);
                    }
                }
            }
            if alive {
                taken.extend(entry.history.clone());
                eprintln!("{}: taking the running tunnel back", entry.id);
                let mut info = SessionInfo::new(&entry.id, &entry.name, entry.stack);
                info.discovery = entry.routing.is_discovery();
                info.pushed = entry.pushed.clone();
                let (info_tx, info_rx) = watch::channel(info);
                let (stop_tx, stop_rx) = watch::channel(false);
                let (answer_tx, answer_rx) = mpsc::channel(1);
                let generation = self.generation.fetch_add(1, Ordering::Relaxed);
                let id = entry.id.clone();
                let ends = Ends { info: info_tx, stop: stop_rx, answers: answer_rx };
                let session = Session::new(self.clone(), generation, entry, ends, None, None);
                let mut sessions = self.lock();
                let task = tokio::spawn(session.run(Start::Adopt)).abort_handle();
                sessions.insert(id, Handle { generation, info: info_rx, stop: stop_tx, answer: answer_tx, task });
                self.changed();
            } else {
                eprintln!("{}: undoing what an ended tunnel left behind", entry.id);
                let mut session = Session::detached(self.clone(), entry);
                session.finish().await;
            }
        }
        // those that ended while the service was not there to see
        let mgr = self.clone();
        blocking(move || mgr.history.close_stale(&taken)).await;
    }

    /// Ends every tunnel the journal knows of and undoes its changes; for
    /// uninstalling, with the service stopped.
    pub async fn stop_all(self: &Arc<Self>) {
        for entry in self.journal.load_all() {
            self.end_process(&entry).await;
            let mut session = Session::detached(self.clone(), entry);
            session.finish().await;
        }
        charon::Charons::remove_files(self);
    }

    /// Ends the program of a tunnel the journal knows of, when it runs.
    async fn end_process(&self, entry: &Entry) {
        let (Some(pid), Some(started)) = (entry.pid, entry.started) else { return };
        if !self.launcher.alive(pid, started) {
            return;
        }
        self.launcher.terminate(pid, started);
        for _ in 0..50 {
            if !self.launcher.alive(pid, started) {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
        self.launcher.kill(pid, started);
    }

    /// Lets every session go without undoing anything, as a crash would.
    #[cfg(test)]
    fn abandon_all(&self) {
        for (_, h) in std::mem::take(&mut *self.lock()) {
            h.task.abort();
        }
    }

    /// A session that ended removes itself, unless a newer one took its id.
    fn forget(&self, id: &str, generation: u64) {
        let mut sessions = self.lock();
        if sessions.get(id).is_some_and(|h| h.generation == generation) {
            sessions.remove(id);
            self.changed();
        }
    }
}

/// A configuration the service wrote, ready for the program to read.
enum Prepared {
    OpenVpn(Zeroizing<String>),
    Forti(Zeroizing<String>),
    /// What goes to charon over VICI once it runs.
    Ipsec(Box<ipsec::Plan>),
    /// No file: what openconnect needs is on its command line, and the
    /// cookie goes on its standard input.
    Cisco { gateway: tunneldeck_core::openconnect::Gateway, cookie: Secret },
    /// No file either: where to connect is the first line the tunnel reads,
    /// and the code is the authenticator's when the client already had it.
    SonicWall { start: String, code: Option<Secret> },
}

enum Start {
    Fresh(Prepared),
    Adopt,
}

/// How the service talks to the program.
enum Running {
    /// Through its management socket, reached once it is open.
    OpenVpn,
    /// Its standard input (none after a restart of the service) and what it
    /// prints.
    Forti { input: Option<Input>, output: Output },
    /// The shared charon's VICI socket, reached once it is open, and what
    /// charon logs about this session. What it is to load, unless it was
    /// taken back after a restart.
    Ipsec { output: Output, plan: Option<Box<ipsec::Plan>> },
    /// What it prints, its hook's lines among it, and the cookie to give it
    /// (none once taken back).
    Cisco { input: Option<Input>, cookie: Option<Secret>, output: Output },
    /// Its standard input, with what it reads first (nothing once taken
    /// back), and what it prints.
    SonicWall { input: Option<Input>, start: Option<(String, Option<Secret>)>, output: Output },
}

/// The session's side of what ties it to its handle.
struct Ends {
    info: watch::Sender<SessionInfo>,
    stop: watch::Receiver<bool>,
    answers: mpsc::Receiver<Secret>,
}

/// What openfortivpn printed so far that still matters.
#[derive(Default)]
struct Forti {
    /// The line it is printing, or a prompt.
    partial: Vec<u8>,
    offer: Offer,
    local: Option<Ipv4Addr>,
    /// Since when its configuration was read.
    started: bool,
    /// Until when a code is awaited.
    code_until: Option<u64>,
    untrusted: bool,
    last_error: Option<String>,
}

/// How the conversation with the tunnel's program ended.
enum End {
    Exited(String),
    /// Asked to stop, by the user or because something went wrong.
    Stop,
    /// The management socket closed.
    Lost,
}

struct Session {
    mgr: Arc<Manager>,
    generation: u64,
    entry: Entry,
    info: watch::Sender<SessionInfo>,
    stop: watch::Receiver<bool>,
    answers: mpsc::Receiver<Secret>,
    username: Option<Secret>,
    password: Option<Secret>,
    /// What went wrong, in the words the user will see.
    failure: Option<String>,
    /// Taken back after a restart of the service: its credentials are gone.
    adopted: bool,
    /// From the log, should the address not lead to the interface.
    device: Option<String>,
    connected: bool,
    stopping: bool,
    /// The gateway no longer takes the session a login got: a new login
    /// brings it back.
    expired: bool,
    /// The failure is the gateway refusing the credentials.
    refused: bool,
    /// For the history: the gateway it goes through, the one tried when
    /// that does not answer, the address it got, and whether it was ever up.
    gateway: Option<String>,
    backup_gateway: Option<String>,
    address: Option<Ipv4Addr>,
    was_up: bool,
    /// Where the tunnel itself goes to, as its program tells: kept out of
    /// the tunnel when all the traffic goes in.
    servers: Vec<Ipv4Addr>,
}

impl Session {
    fn new(
        mgr: Arc<Manager>,
        generation: u64,
        entry: Entry,
        Ends { info, stop, answers }: Ends,
        username: Option<Secret>,
        password: Option<Secret>,
    ) -> Self {
        Self {
            mgr,
            generation,
            entry,
            info,
            stop,
            answers,
            username,
            password,
            failure: None,
            adopted: false,
            device: None,
            connected: false,
            stopping: false,
            expired: false,
            refused: false,
            gateway: None,
            backup_gateway: None,
            address: None,
            servers: Vec::new(),
            was_up: false,
        }
    }

    /// Only to clean up after a tunnel that is gone.
    fn detached(mgr: Arc<Manager>, entry: Entry) -> Self {
        let info = SessionInfo::new(&entry.id, &entry.name, entry.stack);
        let (info, _) = watch::channel(info);
        let (_, stop) = watch::channel(false);
        let (_, answers) = mpsc::channel(1);
        let mut session = Self::new(mgr, u64::MAX, entry, Ends { info, stop, answers }, None, None);
        session.stopping = true;
        session
    }

    /// What clients see of it; they hear of it only if something changed.
    fn update(&self, f: impl FnOnce(&mut SessionInfo)) {
        let mut turned = None;
        let modified = self.info.send_if_modified(|i| {
            let before = i.clone();
            f(i);
            if i.state != before.state {
                turned = Some((before.state.clone(), i.clone()));
            }
            *i != before
        });
        if modified {
            self.mgr.changed();
        }
        if let Some((before, after)) = turned {
            self.note(&before, &after);
        }
    }

    /// Writes down, when this connection is in the history, that it came up
    /// or dropped.
    fn note(&self, before: &SessionState, after: &SessionInfo) {
        let Some(session) = self.entry.history.clone() else { return };
        let at = after.since;
        let event = match (before, &after.state) {
            (SessionState::Connected, SessionState::Reconnecting { reason }) => {
                Event::Down { at, session, reason: reason.clone() }
            }
            (SessionState::Connected, SessionState::Starting | SessionState::Connecting { .. } | SessionState::NeedsCode { .. }) => {
                Event::Down { at, session, reason: "connection lost".into() }
            }
            (_, SessionState::Connected) => Event::Up {
                at,
                session,
                gateway: self.gateway.clone(),
                address: self.address,
                iface: after.iface.clone(),
                routes: after.routes.len().try_into().unwrap_or(u32::MAX),
            },
            _ => return,
        };
        self.mgr.history.add(&event);
    }

    /// Writes down how it ended. Not for one only being cleaned up after:
    /// the service was not there when it ended.
    fn note_end(&self) {
        let Some(session) = self.entry.history.clone().filter(|_| self.generation != u64::MAX) else { return };
        let reason = if self.stopping && self.failure.is_none() {
            EndReason::User
        } else if self.expired {
            EndReason::Expired
        } else if self.was_up {
            EndReason::Dropped
        } else if self.refused {
            EndReason::Refused
        } else {
            EndReason::Failed
        };
        let detail = self.failure.clone().filter(|_| reason != EndReason::User);
        self.mgr.history.add(&Event::End { at: tunneldeck_core::session::now(), session, reason, detail });
    }

    fn set_state(&self, state: SessionState) {
        self.update(|i| i.set_state(state));
    }

    fn fail(&mut self, reason: impl Into<String>) {
        if self.failure.is_none() {
            self.failure = Some(reason.into());
        }
    }

    /// A failure that is the gateway refusing the credentials, unless the
    /// session had failed for something else already.
    fn refuse(&mut self, reason: impl Into<String>) {
        if self.failure.is_none() {
            self.refused = true;
        }
        self.fail(reason);
    }

    fn save(&self) -> io::Result<()> {
        self.mgr.journal.write(&self.entry)
    }

    async fn run(mut self, start: Start) {
        self.adopted = matches!(start, Start::Adopt);
        let (exited, running) = match self.begin(start).await {
            Ok(begun) => begun,
            Err(e) => {
                self.fail(e);
                self.finish().await;
                return;
            }
        };
        self.drive(exited, running).await;
    }

    fn program(&self) -> &'static str {
        program(self.entry.stack)
    }

    /// Up to a running program; returns what tells when it ends, and how to
    /// talk to it.
    async fn begin(&mut self, start: Start) -> Result<(oneshot::Receiver<String>, Running), String> {
        let id = self.entry.id.clone();
        match start {
            // charon is not this session's alone
            Start::Fresh(Prepared::Ipsec(plan)) => self.begin_ipsec(Some(plan)).await,
            Start::Adopt if self.entry.stack == Stack::Ipsec => self.begin_ipsec(None).await,
            Start::Fresh(prepared) => {
                let dir = self.mgr.layout.session_dir(&id);
                let _ = fs::remove_dir_all(&dir);
                private_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                let config = match &prepared {
                    Prepared::OpenVpn(c) => Some((dir.join("config.ovpn"), c.clone())),
                    Prepared::Forti(c) => Some((dir.join("config"), c.clone())),
                    Prepared::Ipsec(_) | Prepared::Cisco { .. } | Prepared::SonicWall { .. } => None,
                };
                let path = match config {
                    Some((path, config)) => {
                        // one a crash left, when it is not in the session's folder
                        let _ = fs::remove_file(&path);
                        write_private(&path, config.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))?;
                        path
                    }
                    None => dir.clone(),
                };
                if let Prepared::Cisco { .. } = prepared {
                    self.entry.nonce = Some(cisco::nonce().map_err(|e| format!("cannot make the hook's nonce: {e}"))?);
                }
                let _ = fs::remove_file(&self.entry.socket);
                // the journal knows of it before anything exists
                self.save().map_err(|e| format!("journal: {e}"))?;
                let log = self.mgr.layout.log(&id);
                let spec = Spec {
                    dir: &dir,
                    config: &path,
                    socket: &self.entry.socket,
                    log: &log,
                    log_owner: self.mgr.layout.log_owner,
                    output: &dir,
                };
                let cannot = |e: io::Error| format!("cannot start {}: {e}", self.program());
                let (launched, running) = match prepared {
                    Prepared::OpenVpn(_) => (self.mgr.launcher.launch(&spec).map_err(cannot)?, Running::OpenVpn),
                    Prepared::Forti(_) => {
                        let t = self.mgr.launcher.launch_forti(&spec).map_err(cannot)?;
                        (t.launched, Running::Forti { input: Some(t.input), output: t.output })
                    }
                    Prepared::Ipsec(_) => unreachable!("begun with the shared charon"),
                    Prepared::Cisco { gateway, cookie } => {
                        let args = self.openconnect_args(&gateway)?;
                        let t = self.mgr.launcher.launch_openconnect(&spec, &args).map_err(cannot)?;
                        (t.launched, Running::Cisco { input: Some(t.input), cookie: Some(cookie), output: t.output })
                    }
                    Prepared::SonicWall { start, code } => {
                        let t = self.mgr.launcher.launch_sonicwall(&spec).map_err(cannot)?;
                        let start = Some((start, code));
                        (t.launched, Running::SonicWall { input: Some(t.input), start, output: t.output })
                    }
                };
                self.entry.pid = Some(launched.pid);
                self.entry.started = Some(launched.started);
                self.update(|i| i.pid = Some(launched.pid));
                if let Err(e) = self.save() {
                    eprintln!("{id}: journal: {e}");
                }
                Ok((launched.exited, running))
            }
            Start::Adopt => {
                let (Some(pid), Some(started)) = (self.entry.pid, self.entry.started) else {
                    return Err("nothing to take back".into());
                };
                self.update(|i| i.pid = Some(pid));
                let layout = &self.mgr.layout;
                let follow = |path: &std::path::Path| {
                    self.mgr
                        .launcher
                        .follow_output(path, &layout.log(&id), layout.log_owner)
                        // the tunnel matters more than its log
                        .unwrap_or_else(|_| launch::silent())
                };
                let running = match self.entry.stack {
                    Stack::Forti => Running::Forti { input: None, output: follow(&self.entry.socket) },
                    Stack::Cisco => Running::Cisco { input: None, cookie: None, output: follow(&self.entry.socket) },
                    Stack::SonicWall => {
                        Running::SonicWall { input: None, start: None, output: follow(&self.entry.socket) }
                    }
                    _ => Running::OpenVpn,
                };
                Ok((launch::watch(self.mgr.clone(), pid, started, self.program()), running))
            }
        }
    }

    async fn reach(&mut self, exited: &mut oneshot::Receiver<String>) -> Result<Box<dyn Io>, End> {
        let deadline = tokio::time::Instant::now() + STARTUP;
        loop {
            match self.mgr.launcher.connect(&self.entry.socket).await {
                Ok(io) => return Ok(io),
                Err(_) if tokio::time::Instant::now() < deadline => {}
                Err(e) => {
                    let what = match self.entry.stack {
                        Stack::Ipsec => "charon's control socket",
                        _ => "openvpn's management interface",
                    };
                    self.fail(format!("{what} did not answer: {e}"));
                    return Err(End::Stop);
                }
            }
            tokio::select! {
                why = &mut *exited => return Err(End::Exited(why.unwrap_or_else(|_| format!("{} ended", self.program())))),
                _ = sleep(Duration::from_millis(100)) => {}
            }
        }
    }

    async fn drive(mut self, mut exited: oneshot::Receiver<String>, running: Running) {
        let end = match running {
            Running::OpenVpn => match self.reach(&mut exited).await {
                Ok(io) => self.converse(io, &mut exited).await,
                Err(End::Stop) => {
                    self.stop_program(None, &mut exited).await;
                    End::Stop
                }
                Err(end) => end,
            },
            Running::Forti { input, output } => self.converse_forti(input, output, &mut exited).await,
            Running::Ipsec { output, plan } => self.converse_ipsec(output, plan, &mut exited).await,
            Running::Cisco { input, cookie, output } => self.converse_cisco(input, cookie, output, &mut exited).await,
            Running::SonicWall { input, start, output } => {
                self.converse_sonicwall(input, start, output, &mut exited).await
            }
        };
        if let End::Exited(why) = end
            && !self.stopping
        {
            self.fail(why);
        }
        self.finish().await;
    }

    /// Answers the program until the session ends, and brings the program
    /// down when it ends for another reason than the program ending.
    async fn converse(&mut self, io: Box<dyn Io>, exited: &mut oneshot::Receiver<String>) -> End {
        let (read, mut write) = tokio::io::split(io);
        let mut lines = BufReader::new(read).lines();
        if self.adopted {
            // ask where it stands; the answer comes as a plain line
            let _ = write.write_all(b"state on\nlog on\nstate\n").await;
        }
        let mut tick = interval(RECONCILE);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let end = loop {
            tokio::select! {
                line = lines.next_line() => match line {
                    Ok(Some(line)) => {
                        if !self.on_line(&line, &mut write).await {
                            break End::Stop;
                        }
                    }
                    _ => break End::Lost,
                },
                why = &mut *exited => break End::Exited(why.unwrap_or_else(|_| "openvpn ended".into())),
                _ = self.stop.changed() => break End::Stop,
                _ = tick.tick() => {
                    if self.connected && !self.entry.routing.is_discovery() {
                        self.reconcile().await;
                    }
                }
            }
        };
        match end {
            End::Stop => {
                self.stop_program(Some(&mut write), exited).await;
                End::Stop
            }
            // openvpn closes it as it exits; give it a moment
            End::Lost => match timeout(Duration::from_secs(5), &mut *exited).await {
                Ok(why) => End::Exited(why.unwrap_or_else(|_| "openvpn ended".into())),
                Err(_) => {
                    self.fail("lost contact with openvpn");
                    self.stop_program(None, exited).await;
                    End::Stop
                }
            },
            // what it said last may still be unread, the reason among it
            End::Exited(why) => {
                while let Ok(Ok(Some(line))) = timeout(Duration::from_millis(500), lines.next_line()).await {
                    self.on_line(&line, &mut write).await;
                }
                End::Exited(why)
            }
        }
    }

    /// openfortivpn: the password on its input from the start, a code when
    /// it asks for one, and what it prints, until the session ends. After a
    /// restart of the service what it printed went with the old one: the
    /// journal tells how far it got.
    async fn converse_forti(
        &mut self,
        mut input: Option<Input>,
        mut output: Output,
        exited: &mut oneshot::Receiver<String>,
    ) -> End {
        let mut st = Forti::default();
        if self.adopted {
            let ok = match self.entry.applied.iface.clone() {
                Some(iface) => {
                    self.device = Some(iface);
                    self.on_connected(None).await
                }
                None => {
                    self.fail("the service restarted while it was connecting: connect again");
                    false
                }
            };
            if !ok {
                return self.end_forti(End::Stop, &mut output, &mut st, exited).await;
            }
        } else {
            self.set_state(SessionState::Connecting { step: "AUTH".into() });
            let line = self.password.as_ref().map(|p| Zeroizing::new(format!("{}\n", p.expose())));
            let sent = match (input.as_mut(), line) {
                (Some(w), Some(line)) => send(w, line.as_bytes()).await,
                _ => false,
            };
            if !sent {
                self.fail("could not give openfortivpn the password");
                return self.end_forti(End::Stop, &mut output, &mut st, exited).await;
            }
        }
        let mut tick = interval(RECONCILE);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let end = loop {
            tokio::select! {
                chunk = output.recv() => match chunk {
                    Some(bytes) => {
                        if !self.on_forti_output(&bytes, &mut st).await {
                            break End::Stop;
                        }
                    }
                    None => break End::Lost,
                },
                Some(code) = self.answers.recv(), if st.code_until.is_some() => {
                    st.code_until = None;
                    let line = Zeroizing::new(format!("{}\n", code.expose()));
                    let sent = match input.as_mut() {
                        Some(w) => send(w, line.as_bytes()).await,
                        None => false,
                    };
                    if !sent {
                        self.fail("could not give openfortivpn the code");
                        break End::Stop;
                    }
                    self.set_state(SessionState::Connecting { step: "AUTH".into() });
                }
                why = &mut *exited => break End::Exited(why.unwrap_or_else(|_| "openfortivpn ended".into())),
                _ = self.stop.changed() => break End::Stop,
                _ = tick.tick() => {
                    if st.code_until.is_some_and(|until| tunneldeck_core::session::now() > until) {
                        self.fail("no code came in time");
                        break End::Stop;
                    }
                    if self.connected && !self.entry.routing.is_discovery() {
                        self.reconcile().await;
                    }
                }
            }
        };
        self.end_forti(end, &mut output, &mut st, exited).await
    }

    async fn end_forti(&mut self, end: End, output: &mut Output, st: &mut Forti, exited: &mut oneshot::Receiver<String>) -> End {
        match end {
            End::Stop => {
                self.stop_program(None, exited).await;
                End::Stop
            }
            End::Lost => match timeout(Duration::from_secs(5), &mut *exited).await {
                Ok(why) => End::Exited(why.unwrap_or_else(|_| "openfortivpn ended".into())),
                Err(_) => {
                    self.fail("lost track of what openfortivpn prints");
                    self.stop_program(None, exited).await;
                    End::Stop
                }
            },
            // what it printed last may still be on its way, the reason among it
            End::Exited(why) => {
                while let Ok(Some(bytes)) = timeout(Duration::from_millis(500), output.recv()).await {
                    self.on_forti_output(&bytes, st).await;
                }
                if !self.stopping
                    && let Some(e) = st.last_error.take()
                {
                    self.fail(format!("openfortivpn: {e}"));
                }
                End::Exited(why)
            }
        }
    }

    /// `false` to stop.
    async fn on_forti_output(&mut self, bytes: &[u8], st: &mut Forti) -> bool {
        if !st.started {
            // it prints once it has read its configuration
            st.started = true;
            let _ = fs::remove_file(self.mgr.layout.session_dir(&self.entry.id).join("config"));
        }
        st.partial.extend_from_slice(bytes);
        while let Some(i) = st.partial.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = st.partial.drain(..=i).collect();
            if !self.on_forti_line(&String::from_utf8_lossy(&line), st).await {
                return false;
            }
        }
        match fortiout::prompt(&String::from_utf8_lossy(&st.partial)) {
            Some(Prompt::Code) => {
                st.partial.clear();
                let until = tunneldeck_core::session::now() + CODE_WAIT.as_secs();
                st.code_until = Some(until);
                self.set_state(SessionState::NeedsCode { until, kind: None, prompt: None });
            }
            // written before it was asked
            Some(Prompt::Password) => st.partial.clear(),
            // a line with no end would grow for ever
            None if st.partial.len() > 64 * 1024 => st.partial.clear(),
            None => {}
        }
        true
    }

    /// `false` to stop.
    async fn on_forti_line(&mut self, line: &str, st: &mut Forti) -> bool {
        let parsed = fortiout::parse(line);
        if st.offer.take(&parsed)
            && let Some(pushed) = st.offer.pushed()
        {
            self.entry.pushed = Some(pushed.clone());
            self.update(|i| i.pushed = Some(pushed));
        }
        match parsed {
            fortiout::Line::Authenticated => self.set_state(SessionState::Connecting { step: "GET_CONFIG".into() }),
            fortiout::Line::Addresses { local, .. } => {
                st.local = local;
                self.set_state(SessionState::Connecting { step: "ASSIGN_IP".into() });
            }
            fortiout::Line::InterfaceUp(name) => self.device = Some(name),
            fortiout::Line::Up => return self.on_connected(st.local).await,
            fortiout::Line::Refused => self.refuse("the gateway refused the username, password or code"),
            fortiout::Line::Untrusted => {
                st.untrusted = true;
                self.fail("the gateway's certificate is not trusted");
            }
            fortiout::Line::Digest(d) if st.untrusted => {
                self.failure = Some(format!(
                    "the gateway's certificate is not trusted: if this is the right gateway, put {d} in the item's trusted_cert field"
                ));
            }
            fortiout::Line::Error(text) => {
                eprintln!("{}: openfortivpn: {text}", self.entry.id);
                st.last_error = Some(text);
            }
            _ => {}
        }
        true
    }

    /// Ends the program, when it is still there: through openvpn's
    /// management socket when there is one, or else by a signal.
    async fn stop_program(&mut self, write: Option<&mut WriteHalf<Box<dyn Io>>>, exited: &mut oneshot::Receiver<String>) {
        self.stopping = true;
        self.set_state(SessionState::Disconnecting);
        // the routes first, while the tunnel still carries the DNS
        self.teardown().await;
        let process = self.entry.pid.zip(self.entry.started);
        match (write, process) {
            (Some(write), _) => {
                let _ = write.write_all(b"signal SIGTERM\n").await;
            }
            (None, Some((pid, started))) => self.mgr.launcher.terminate(pid, started),
            (None, None) => {}
        }
        if timeout(STOPPING, &mut *exited).await.is_err()
            && let (Some(pid), Some(started)) = (self.entry.pid, self.entry.started)
        {
            eprintln!("{}: {} did not stop, killing it", self.entry.id, self.program());
            self.mgr.launcher.kill(pid, started);
            let _ = timeout(Duration::from_secs(3), &mut *exited).await;
        }
    }

    /// Undoes everything and lets the session go: listed as failed when it
    /// failed, gone when the user asked.
    async fn finish(&mut self) {
        self.connected = false;
        self.teardown().await;
        let id = self.entry.id.clone();
        if self.entry.stack == Stack::Ipsec {
            // one of a service from before the sessions shared a charon
            let old = self.mgr.layout.old_charon(&id);
            if self.entry.socket == old.vici {
                self.entry.slot.get_or_insert(0);
                for path in [old.conf, old.output, old.vici] {
                    let _ = fs::remove_file(path);
                }
            }
            // its place, when it did not get to leave by itself
            if let Some((pid, started)) = self.mgr.charon.release(&id) {
                charon::Charons::stop(&self.mgr, pid, started).await;
            }
        }
        if let Some(kernel) = self.entry.ipsec.take() {
            self.forget_ipsec(kernel).await;
        }
        if self.entry.stack == Stack::Ipsec {
            self.drop_xfrm().await;
        }
        let _ = fs::remove_dir_all(self.mgr.layout.session_dir(&id));
        // the shared charon's socket is not this session's to remove
        if self.entry.stack != Stack::Ipsec {
            let _ = fs::remove_file(&self.entry.socket);
        }
        let kept = if self.entry.applied.is_empty() {
            self.mgr.journal.remove(&id)
        } else {
            // the next start tries again
            let a = &self.entry.applied;
            eprintln!("{id}: could not undo {} route(s), {} local route(s), DNS: {}", a.routes.len(), a.pins.len(), a.dns.is_some());
            self.save()
        };
        if let Err(e) = kept {
            eprintln!("{id}: journal: {e}");
        }
        self.note_end();
        if self.stopping && self.failure.is_none() {
            self.mgr.forget(&id, self.generation);
        } else {
            let reason = self.failure.clone().unwrap_or_else(|| format!("{} stopped", self.program()));
            eprintln!("{id}: {reason}");
            self.publish();
            let refused = self.refused;
            self.update(|i| i.refused = refused);
            self.set_state(if self.expired { SessionState::Expired { reason } } else { SessionState::Failed { reason } });
        }
    }

    /// `false` to stop.
    async fn on_line(&mut self, line: &str, write: &mut WriteHalf<Box<dyn Io>>) -> bool {
        match mgmt::parse(line) {
            Line::Hold => {
                // openvpn has read its configuration: the key goes
                let _ = fs::remove_file(self.mgr.layout.session_dir(&self.entry.id).join("config.ovpn"));
                send(write, b"state on\nlog on\nhold release\n").await
            }
            Line::Password(Password::Need { kind, static_challenge }) => {
                if static_challenge {
                    self.fail("the server asks for a one-time code, which TunnelDeck does not answer for OpenVPN yet");
                    return false;
                }
                let (Some(user), Some(password)) = (&self.username, &self.password) else {
                    self.fail(if self.adopted {
                        "openvpn asked for the password again after the service restarted: connect again"
                    } else {
                        "the server asks for a username and password"
                    });
                    return false;
                };
                if kind != "Auth" {
                    self.fail(format!("openvpn asks for {kind:?}, which TunnelDeck does not answer"));
                    return false;
                }
                let (Ok(u), Ok(p)) = (mgmt::username(&kind, user), mgmt::password_command(&kind, password)) else {
                    self.fail("the username or password has a line break");
                    return false;
                };
                send(write, u.as_bytes()).await && send(write, p.as_bytes()).await
            }
            Line::Password(Password::Failed { challenge, .. }) => {
                if challenge {
                    self.fail("the server asks for a one-time code, which TunnelDeck does not answer for OpenVPN yet");
                } else {
                    self.refuse("the server refused the username or password");
                }
                true
            }
            Line::State(state) => self.on_state(state).await,
            // the answer to `state`, after a restart of the service
            Line::Text(text) => match mgmt::state_fields(&text) {
                Some(state) => self.on_state(state).await,
                None => true,
            },
            Line::Log { text, .. } => {
                if let Some(pushed) = push::from_log(&text) {
                    self.entry.pushed = Some(pushed.clone());
                    self.update(|i| i.pushed = Some(pushed));
                }
                if let Some(device) = mgmt::opened_device(&text) {
                    self.device = Some(device.to_owned());
                }
                true
            }
            Line::Fatal(text) => {
                self.fail(text);
                true
            }
            Line::Error(text) => {
                eprintln!("{}: openvpn: {text}", self.entry.id);
                true
            }
            _ => true,
        }
    }

    async fn on_state(&mut self, state: State) -> bool {
        match state.name {
            StateName::Connected => {
                if let Some(remote) = state.remote {
                    self.gateway = Some(remote.to_string());
                    if let std::net::IpAddr::V4(remote) = remote {
                        self.servers = vec![remote];
                    }
                }
                self.on_connected(state.local).await
            }
            StateName::Reconnecting => {
                self.connected = false;
                let reason = if state.detail.is_empty() { "connection lost".to_owned() } else { state.detail };
                self.set_state(SessionState::Reconnecting { reason });
                true
            }
            StateName::Exiting => {
                self.connected = false;
                if !self.stopping && !state.detail.is_empty() && state.detail != "SIGTERM" {
                    self.fail(format!("openvpn stopped: {}", state.detail));
                }
                self.set_state(SessionState::Disconnecting);
                true
            }
            name => {
                self.set_state(SessionState::Connecting { step: name.as_str().to_owned() });
                true
            }
        }
    }

    async fn on_connected(&mut self, local: Option<Ipv4Addr>) -> bool {
        let net = self.mgr.net.clone();
        let interfaces = blocking(move || net.interfaces()).await.unwrap_or_default();
        let by_address = local.and_then(|ip| interfaces.iter().find(|i| i.ipv4.contains(&ip)).map(|i| i.name.clone()));
        let device = self.device.clone().filter(|d| interfaces.iter().any(|i| &i.name == d));
        let Some(iface) = by_address.or(device) else {
            self.fail("connected, but the tunnel's interface could not be found");
            return false;
        };
        if self.entry.applied.iface.as_ref().is_some_and(|old| *old != iface) {
            // a new interface after a reconnection: the old one's are gone
            self.teardown().await;
        }
        let same = self.entry.applied.iface.as_deref() == Some(iface.as_str());
        self.entry.applied.iface = Some(iface.clone());
        if let Err(e) = self.save() {
            eprintln!("{}: journal: {e}", self.entry.id);
        }
        if !self.entry.routing.is_discovery() {
            let table = match self.table().await {
                Ok(t) => t,
                Err(e) => {
                    self.fail(format!("cannot read the routing table: {e}"));
                    return false;
                }
            };
            let actions = if same {
                apply::reconcile(&self.entry.applied, &table)
            } else {
                let follows = self.entry.routing.follow;
                let (routing, mut told) = self.entry.routing.settled(self.entry.pushed.as_ref());
                // what the profile leaves out is the server's; followed, it
                // is settled already, with what was left out of it
                let dns = if routing.dns_servers.is_empty() && !follows {
                    self.entry.pushed.as_ref().map(|p| p.dns.clone()).unwrap_or_default()
                } else {
                    routing.dns_servers.clone()
                };
                let servers = if routing.all_traffic { self.servers().await } else { Vec::new() };
                let (actions, warnings) = apply::connect(&self.entry.id, &routing, &dns, &servers, &iface, &table);
                told.extend(warnings);
                self.update(|i| i.warnings = told);
                actions
            };
            let warnings = self.execute(actions).await;
            self.update(|i| i.warnings.extend(warnings));
        }
        self.connected = true;
        self.was_up = true;
        self.address = local.or(self.address);
        self.publish();
        self.set_state(SessionState::Connected);
        true
    }

    /// The server's addresses: what its program told, or else what its name
    /// stands for. A name with several addresses has them all kept out of
    /// the tunnel: which one the program took is not known.
    async fn servers(&self) -> Vec<Ipv4Addr> {
        if !self.servers.is_empty() {
            return self.servers.clone();
        }
        let Some(host) = self.gateway.clone() else { return Vec::new() };
        if let Ok(ip) = host.parse() {
            return vec![ip];
        }
        let found = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((host, 443))).await;
        let mut out: Vec<Ipv4Addr> = Vec::new();
        for addr in found.ok().and_then(Result::ok).into_iter().flatten() {
            if let std::net::IpAddr::V4(ip) = addr.ip()
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
        out.truncate(8);
        out
    }

    fn publish(&self) {
        let applied = &self.entry.applied;
        self.update(|i| {
            i.iface = applied.iface.clone();
            i.routes = applied.routes.clone();
            i.dns_domains = applied.dns.as_ref().map(|d| d.domains.clone()).unwrap_or_default();
        });
    }

    async fn table(&self) -> tunneldeck_sys::Result<tunneldeck_core::routes::RouteSnapshot> {
        let net = self.mgr.net.clone();
        blocking(move || net.route_table()).await
    }

    async fn reconcile(&mut self) {
        let Ok(table) = self.table().await else { return };
        let actions = apply::reconcile(&self.entry.applied, &table);
        if !actions.is_empty() {
            // something else changed the table: worth knowing when
            for a in &actions {
                eprintln!("{}: putting back: {a}", self.entry.id);
            }
            let warnings = self.execute(actions).await;
            for w in &warnings {
                eprintln!("{}: {w}", self.entry.id);
            }
            self.publish();
        }
    }

    async fn teardown(&mut self) {
        if self.entry.applied.is_empty() {
            return;
        }
        let table = match self.table().await {
            Ok(t) => t,
            Err(e) => {
                eprintln!("{}: cannot read the routing table: {e}", self.entry.id);
                return;
            }
        };
        // gone with the interface, most often, when the tunnel died
        apply::forget_gone(&mut self.entry.applied, &table);
        let actions = apply::teardown(&self.entry.applied, &table);
        for w in self.execute(actions).await {
            eprintln!("{}: {w}", self.entry.id);
        }
        // the interface may have gone while a route through it was removed
        if !self.entry.applied.is_empty()
            && let Ok(table) = self.table().await
        {
            apply::forget_gone(&mut self.entry.applied, &table);
        }
        self.publish();
    }

    /// Each change is in the journal before it is made, and leaves it once
    /// undone.
    async fn execute(&mut self, actions: Vec<Action>) -> Vec<Warning> {
        let mut warnings = Vec::new();
        for action in actions {
            let adds = matches!(action, Action::AddRoute { .. } | Action::AddPin { .. } | Action::SetDns(_));
            if adds {
                self.entry.applied.record(&action);
                if let Err(e) = self.save() {
                    self.entry.applied.forget(&action);
                    warnings.push(Warning::NotApplied { action, reason: format!("journal: {e}") });
                    continue;
                }
            }
            let net = self.mgr.net.clone();
            let step = action.clone();
            let done = blocking(move || net.execute(&step)).await;
            match done {
                Ok(()) if adds => {}
                Ok(()) => {
                    self.entry.applied.forget(&action);
                    let _ = self.save();
                }
                Err(e) => {
                    if adds {
                        // never made, so not ours to undo
                        self.entry.applied.forget(&action);
                        let _ = self.save();
                    }
                    if action != Action::FlushDnsCache {
                        warnings.push(Warning::NotApplied { action, reason: e.to_string() });
                    }
                }
            }
        }
        warnings
    }
}

/// The host of an `https://host[:port]/path` address.
fn host_of(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let host = rest.split(['/', '?', '#']).next()?;
    (!host.is_empty()).then(|| host.to_owned())
}

async fn send(write: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> bool {
    write.write_all(bytes).await.is_ok()
}

fn write_private(path: &std::path::Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    file.write_all(bytes)
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.expect("a network step panicked")
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::launch::Sim;
    use tunneldeck_core::routes::{Gateway, Route, RouteFlags, RouteSnapshot};
    use tunneldeck_sys::net::FakeNet;

    fn table() -> RouteSnapshot {
        let up = RouteFlags { up: true, ..Default::default() };
        RouteSnapshot::new(vec![
            Route {
                dest: "0.0.0.0/0".parse().unwrap(),
                gateway: Gateway::Addr(Ipv4Addr::new(192, 168, 50, 1)),
                iface: "en0".into(),
                flags: RouteFlags { gateway: true, ..up },
            },
            Route { dest: "192.168.50.0/24".parse().unwrap(), gateway: Gateway::Link("en0".into()), iface: "en0".into(), flags: up },
        ])
    }

    pub struct Fixture {
        pub mgr: Arc<Manager>,
        pub net: Arc<FakeNet>,
        dir: std::path::PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    pub fn fixture() -> Fixture {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("td-sessions-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let net = Arc::new(FakeNet::new(table(), Vec::new()));
        // charon's files apart, as the service has them on Linux
        let charon = cfg!(target_os = "linux").then(|| dir.join("run"));
        let layout =
            Layout { run: dir.join("run"), logs: dir.join("logs"), log_owner: None, charon, history: dir.join("history") };
        let mgr = Manager::new(net.clone(), Launcher::Sim(Sim::new(net.clone())), layout).unwrap();
        Fixture { mgr, net, dir }
    }

    pub fn request(password: &str) -> StackRequest {
        StackRequest::OpenVpn {
            config: Secret::new("client\ndev tun\nremote vpn.example.com 1194\nauth-user-pass\n"),
            username: Some(Secret::new("ana")),
            password: Some(Secret::new(password)),
        }
    }

    pub fn routing() -> Routing {
        Routing {
            routes: vec!["10.50.0.0/16".parse().unwrap()],
            dns_domains: vec!["corp.example".into()],
            ..Default::default()
        }
    }

    pub async fn until(mgr: &Manager, id: &str, what: impl Fn(Option<&SessionInfo>) -> bool) -> Option<SessionInfo> {
        // an IPsec login turned down takes a few seconds to tell
        for _ in 0..800 {
            let found = mgr.sessions().into_iter().find(|s| s.id == id);
            if what(found.as_ref()) {
                return found;
            }
            sleep(Duration::from_millis(10)).await;
        }
        panic!("{id} never got there: {:?}", mgr.sessions());
    }

    pub fn state(s: Option<&SessionInfo>) -> Option<&SessionState> {
        s.map(|s| &s.state)
    }

    #[tokio::test]
    async fn connects_applies_and_undoes() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), request("pw")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        // the server's DNS server goes through the tunnel too
        assert_eq!(s.routes, ["10.50.0.0/16".parse().unwrap(), "10.99.0.53/32".parse().unwrap()]);
        assert_eq!(s.dns_domains, ["corp.example"]);
        // the profile names no DNS server: the server's
        let dns = f.net.state().dns.get("tunneldeck-acme").cloned().unwrap();
        assert_eq!(dns.servers, [Ipv4Addr::new(10, 99, 0, 53)]);
        assert_eq!(s.pushed.unwrap().domains, ["sim.example"]);
        let iface = s.iface.unwrap();
        assert!(f.net.state().table.routes.iter().any(|r| r.iface == iface && r.dest == "10.50.0.0/16".parse().unwrap()));
        assert!(f.mgr.connect("acme".into(), "Acme".into(), routing(), request("pw")).is_err());
        assert_eq!(f.mgr.journal.load_all().len(), 1);

        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;
        assert!(f.net.state().dns.is_empty());
        assert!(!f.net.state().table.routes.iter().any(|r| r.iface == iface));
        assert!(f.mgr.journal.load_all().is_empty());
        assert!(!f.mgr.layout.session_dir("acme").exists());
    }

    #[tokio::test]
    async fn tells_watchers_what_changed() {
        let f = fixture();
        assert_eq!(f.mgr.changes(), 0);
        // nothing changes: the wait ends by itself
        f.mgr.changed_since(0, Duration::from_millis(20)).await;
        // a count from before: at once
        timeout(Duration::from_secs(1), f.mgr.changed_since(7, Duration::from_secs(60))).await.unwrap();

        let mgr = f.mgr.clone();
        let watching = tokio::spawn(async move { mgr.changed_since(0, Duration::from_secs(60)).await });
        tokio::task::yield_now().await;
        f.mgr.connect("acme".into(), "Acme".into(), routing(), request("pw")).unwrap();
        timeout(Duration::from_secs(1), watching).await.unwrap().unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;
        let connected = f.mgr.changes();
        assert!(connected > 1, "connecting, then connected: {connected}");
        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;
        assert!(f.mgr.changes() > connected);
    }

    #[tokio::test]
    async fn cleans_only_its_own_entries_that_no_session_holds() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), request("pw")).unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;
        let entry = |key: &str| tunneldeck_core::apply::DnsSetting {
            key: key.into(),
            servers: vec![Ipv4Addr::new(10, 1, 0, 53)],
            domains: vec!["gone.example".into()],
            match_only: true,
            all: false,
            iface: "utun42".into(),
        };
        for key in ["tunneldeck-ghost", "vpn-scripts-other", "tunneldeck-../bad"] {
            f.net.state().dns.insert(key.into(), entry(key));
        }

        assert_eq!(f.mgr.clean(), ["DNS entry tunneldeck-ghost"]);
        let left: Vec<String> = f.net.state().dns.keys().cloned().collect();
        // the live session's stays, and what is not the service's
        assert_eq!(left, ["tunneldeck-../bad", "tunneldeck-acme", "vpn-scripts-other"]);
        assert!(f.net.state().done.contains(&Action::FlushDnsCache));
        assert!(f.mgr.clean().is_empty());
    }

    #[tokio::test]
    async fn a_refused_password_fails_once() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), request("wrong")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        assert_eq!(s.state, SessionState::Failed { reason: "the server refused the username or password".into() });
        // not worth trying again as it is
        assert!(s.refused);
        assert!(f.net.state().done.is_empty());
        assert!(f.mgr.journal.load_all().is_empty());
        // seen, then dismissed
        f.mgr.disconnect("acme").unwrap();
        assert!(f.mgr.sessions().is_empty());
        assert!(f.mgr.disconnect("acme").is_err());
    }

    #[tokio::test]
    async fn discovery_changes_nothing() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), Routing::default(), request("pw")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert!(s.discovery && s.routes.is_empty());
        assert_eq!(s.pushed.unwrap().routes, ["10.99.0.0/16".parse().unwrap()]);
        assert!(f.net.state().done.is_empty());
    }

    #[tokio::test]
    async fn follows_the_servers_offer_when_told_to() {
        let f = fixture();
        let follow = Routing { follow: true, ..Default::default() };
        f.mgr.connect("acme".into(), "Acme".into(), follow, request("pw")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert!(!s.discovery && s.warnings.is_empty(), "{:?}", s.warnings);
        // the offered network holds the offered DNS server: no route of its own
        assert_eq!(s.routes, ["10.99.0.0/16".parse().unwrap()]);
        assert_eq!(s.dns_domains, ["sim.example"]);
        let dns = f.net.state().dns.get("tunneldeck-acme").cloned().unwrap();
        assert_eq!(dns.servers, [Ipv4Addr::new(10, 99, 0, 53)]);

        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;
        assert!(f.net.state().dns.is_empty());
        assert!(!f.net.state().table.routes.iter().any(|r| r.dest == "10.99.0.0/16".parse().unwrap()));
    }

    #[tokio::test]
    async fn takes_all_the_traffic_and_gives_it_back() {
        let f = fixture();
        let before = f.net.state().table.clone();
        let all = Routing { all_traffic: true, ..Default::default() };
        f.mgr.connect("acme".into(), "Acme".into(), all, request("pw")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert!(s.warnings.is_empty(), "{:?}", s.warnings);
        let [low, high] = apply::halves();
        assert!(s.routes.contains(&low) && s.routes.contains(&high), "{:?}", s.routes);
        let dns = f.net.state().dns.get("tunneldeck-acme").cloned().unwrap();
        assert!(dns.all && dns.servers == [Ipv4Addr::new(10, 99, 0, 53)]);
        // the default route is as it was
        let defaults = |t: &tunneldeck_core::routes::RouteSnapshot| {
            t.routes.iter().filter(|r| r.dest.is_default()).cloned().collect::<Vec<_>>()
        };
        assert_eq!(defaults(&f.net.state().table), defaults(&before));

        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;
        assert!(f.net.state().dns.is_empty());
        assert!(!f.net.state().table.routes.iter().any(|r| r.dest == low || r.dest == high));
    }

    #[tokio::test]
    async fn puts_back_what_goes_missing() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), request("pw")).unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;
        let dest = "10.50.0.0/16".parse().unwrap();
        f.net.state().table.routes.retain(|r| r.dest != dest);
        for _ in 0..600 {
            if f.net.state().table.routes.iter().any(|r| r.dest == dest) {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
        panic!("the route did not come back");
    }

    #[tokio::test]
    async fn a_tunnel_that_dies_takes_its_routes_with_it() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), request("pw")).unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;
        let entry = f.mgr.journal.load_all().remove(0);
        // kill -9: the interface goes, and the kernel removes its routes
        f.mgr.launcher.kill(entry.pid.unwrap(), entry.started.unwrap());
        let s = until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        assert!(matches!(s.state, SessionState::Failed { .. }), "{:?}", s.state);
        assert_eq!(s.routes, []);
        assert!(f.net.state().dns.is_empty());
        // nothing left for the next start to retry
        assert!(f.mgr.journal.load_all().is_empty());
        assert!(!f.net.state().done.iter().any(|a| matches!(a, Action::DeleteRoute { .. })));
    }

    #[tokio::test]
    async fn takes_running_tunnels_back_and_cleans_up_dead_ones() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), request("pw")).unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;
        // a dead one: a pid no simulation has, with a DNS entry left behind
        let mut dead = f.mgr.journal.load_all().remove(0);
        dead.id = "gone".into();
        dead.pid = Some(1);
        dead.socket = f.mgr.layout.socket("gone");
        let mut key = f.net.state().dns["tunneldeck-acme"].clone();
        key.key = "tunneldeck-gone".into();
        dead.applied = apply::Applied { iface: Some("utun7".into()), dns: Some(key.clone()), ..Default::default() };
        f.net.state().dns.insert(key.key.clone(), key);
        f.mgr.journal.write(&dead).unwrap();

        // the service dies, and a new one starts over the same system
        f.mgr.abandon_all();
        let Launcher::Sim(sim) = &f.mgr.launcher else { unreachable!() };
        let again = Manager::new(f.net.clone(), Launcher::Sim(sim.clone()), f.mgr.layout.clone()).unwrap();
        again.recover().await;
        let s = until(&again, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert_eq!(s.routes.len(), 2);
        assert!(!f.net.state().dns.contains_key("tunneldeck-gone"));
        assert_eq!(again.journal.load_all().len(), 1);
        // nothing added twice
        let dest = "10.50.0.0/16".parse().unwrap();
        assert_eq!(f.net.state().table.routes.iter().filter(|r| r.dest == dest).count(), 1);

        // uninstalling: the service is stopped first
        again.abandon_all();
        again.stop_all().await;
        assert!(again.journal.load_all().is_empty());
        assert!(f.net.state().dns.is_empty());
    }

    #[tokio::test]
    async fn refuses_bad_requests_up_front() {
        let f = fixture();
        let bad_config = StackRequest::OpenVpn { config: Secret::new("client\nup /tmp/x.sh\n"), username: None, password: None };
        assert!(matches!(f.mgr.connect("acme".into(), "Acme".into(), routing(), bad_config), Err(ConnectError::Refused(_))));
        let no_password = StackRequest::OpenVpn {
            config: Secret::new("client\ndev tun\nremote vpn.example.com\nauth-user-pass\n"),
            username: None,
            password: None,
        };
        assert!(f.mgr.connect("acme".into(), "Acme".into(), routing(), no_password).is_err());
        assert!(f.mgr.connect("Bad Id".into(), "Acme".into(), routing(), request("pw")).is_err());
        // nothing that would leave its line in openfortivpn's file
        let StackRequest::Forti { gateway, password, .. } = forti_request("pw") else { unreachable!() };
        let bad_user = StackRequest::Forti { gateway, username: Secret::new("ana\npppd = /tmp/sh"), password };
        assert!(matches!(f.mgr.connect("acme".into(), "Acme".into(), routing(), bad_user), Err(ConnectError::Refused(_))));
        assert!(f.mgr.connect("acme".into(), "Acme".into(), routing(), forti_request("a\nb")).is_err());
        assert!(f.mgr.sessions().is_empty());
    }

    pub fn forti_request(password: &str) -> StackRequest {
        StackRequest::Forti {
            gateway: forti::config::Gateway {
                host: "vpn.example.com".into(),
                port: 10443,
                realm: None,
                trusted_certs: Vec::new(),
            },
            username: Secret::new("ana"),
            password: Secret::new(password),
        }
    }

    #[tokio::test]
    async fn connects_a_fortigate_and_undoes_it() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), forti_request("pw")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert_eq!(s.stack, Stack::Forti);
        let iface = s.iface.clone().unwrap();
        assert!(iface.starts_with("ppp"), "{iface}");
        // the gateway's DNS server, through the tunnel
        assert_eq!(s.routes, ["10.50.0.0/16".parse().unwrap(), "10.98.0.53/32".parse().unwrap()]);
        assert_eq!(f.net.state().dns["tunneldeck-acme"].servers, [Ipv4Addr::new(10, 98, 0, 53)]);
        let pushed = s.pushed.unwrap();
        assert_eq!(pushed.routes, ["10.98.0.0/16".parse().unwrap()]);
        assert_eq!(pushed.domains, ["sim.example"]);
        assert!(!pushed.redirect_gateway);
        // its configuration is gone once read
        assert!(!f.mgr.layout.session_dir("acme").join("config").exists());

        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;
        assert!(f.net.state().dns.is_empty());
        assert!(!f.net.state().table.routes.iter().any(|r| r.iface == iface));
        assert!(f.mgr.journal.load_all().is_empty());
    }

    #[tokio::test]
    async fn asks_for_a_code() {
        let f = fixture();
        assert!(f.mgr.answer("acme", Secret::new("123456")).is_err());
        f.mgr.connect("acme".into(), "Acme".into(), routing(), forti_request("code")).unwrap();
        let s = until(&f.mgr, "acme", |s| matches!(state(s), Some(SessionState::NeedsCode { .. }))).await.unwrap();
        let SessionState::NeedsCode { until: deadline, .. } = s.state else { unreachable!() };
        assert!(deadline > tunneldeck_core::session::now() + 100);
        // only a code
        assert!(matches!(f.mgr.answer("acme", Secret::new("12 34")), Err(ConnectError::Refused(_))));
        f.mgr.answer("acme", Secret::new("123456")).unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;
        assert!(f.mgr.answer("acme", Secret::new("123456")).is_err());

        f.mgr.connect("beta".into(), "Beta".into(), Routing::default(), forti_request("code")).unwrap();
        until(&f.mgr, "beta", |s| matches!(state(s), Some(SessionState::NeedsCode { .. }))).await;
        f.mgr.answer("beta", Secret::new("654321")).unwrap();
        let s = until(&f.mgr, "beta", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        assert_eq!(s.state, SessionState::Failed { reason: "the gateway refused the username, password or code".into() });
        assert!(s.refused);
    }

    #[tokio::test]
    async fn a_refused_fortigate_password_fails_once() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), forti_request("wrong")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        assert_eq!(s.state, SessionState::Failed { reason: "the gateway refused the username, password or code".into() });
        assert!(s.refused);
        assert!(f.net.state().done.is_empty());
        assert!(f.mgr.journal.load_all().is_empty());
    }

    #[tokio::test]
    async fn writes_the_history_down() {
        let f = fixture();
        let all = |mgr: &Manager| mgr.history(0, u64::MAX).records;
        // refused: an attempt that never came up
        f.mgr.connect("acme".into(), "Acme".into(), routing(), forti_request("wrong")).unwrap();
        until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await;
        f.mgr.disconnect("acme").unwrap();
        // up, then disconnected on request
        f.mgr.connect("acme".into(), "Acme".into(), routing(), forti_request("pw")).unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;
        assert_eq!(all(&f.mgr)[1].ended, None);
        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;
        let records = all(&f.mgr);
        assert_eq!(records.len(), 2);
        assert_eq!((records[0].end, records[0].connected), (Some(EndReason::Refused), None));
        assert_eq!(records[0].detail.as_deref(), Some("the gateway refused the username, password or code"));
        let r = &records[1];
        assert_eq!((r.profile.as_str(), r.name.as_str(), r.stack), ("acme", "Acme", Stack::Forti));
        assert_eq!((r.end, r.detail.as_deref()), (Some(EndReason::User), None));
        assert!(r.connected.is_some() && r.iface.is_some() && r.address.is_some() && r.routes > 0, "{r:?}");
        assert_eq!(r.gateway.as_deref(), Some("vpn.example.com"));

        // the service restarts with one up: taken back, the same record
        f.mgr.connect("beta".into(), "Beta".into(), routing(), request("pw")).unwrap();
        until(&f.mgr, "beta", |s| state(s) == Some(&SessionState::Connected)).await;
        f.mgr.abandon_all();
        let Launcher::Sim(sim) = &f.mgr.launcher else { unreachable!() };
        let again = Manager::new(f.net.clone(), Launcher::Sim(sim.clone()), f.mgr.layout.clone()).unwrap();
        again.recover().await;
        until(&again, "beta", |s| state(s) == Some(&SessionState::Connected)).await;
        let records = all(&again);
        assert_eq!(records.len(), 3);
        assert_eq!((records[2].ended, records[2].drops.len()), (None, 0));

        // the computer restarts: nothing of it runs any more
        again.abandon_all();
        let fresh = Manager::new(f.net.clone(), Launcher::Sim(Sim::new(f.net.clone())), f.mgr.layout.clone()).unwrap();
        fresh.recover().await;
        let records = all(&fresh);
        assert_eq!(records.len(), 3);
        assert_eq!(records[2].end, Some(EndReason::Stopped));

        // off: nothing new is written down, and it says so
        fresh.history_settings(Some(false), None).unwrap();
        fresh.connect("acme".into(), "Acme".into(), routing(), forti_request("pw")).unwrap();
        until(&fresh, "acme", |s| state(s) == Some(&SessionState::Connected)).await;
        fresh.disconnect("acme").unwrap();
        until(&fresh, "acme", |s| s.is_none()).await;
        let page = fresh.history(0, u64::MAX);
        assert_eq!(page.records.len(), 3);
        assert_eq!(page.marks.len(), 1);
        fresh.clear_history().unwrap();
        assert!(fresh.history(0, u64::MAX).records.is_empty());
    }

    #[tokio::test]
    async fn takes_a_running_fortigate_back() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), forti_request("pw")).unwrap();
        let before = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        f.mgr.abandon_all();
        let Launcher::Sim(sim) = &f.mgr.launcher else { unreachable!() };
        let again = Manager::new(f.net.clone(), Launcher::Sim(sim.clone()), f.mgr.layout.clone()).unwrap();
        again.recover().await;
        let s = until(&again, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert_eq!((s.iface, s.routes.len(), s.pid), (before.iface, 2, before.pid));
        let dest = "10.50.0.0/16".parse().unwrap();
        assert_eq!(f.net.state().table.routes.iter().filter(|r| r.dest == dest).count(), 1);
        again.disconnect("acme").unwrap();
        until(&again, "acme", |s| s.is_none()).await;
        assert!(f.net.state().dns.is_empty());
        assert!(again.journal.load_all().is_empty());
    }
}
