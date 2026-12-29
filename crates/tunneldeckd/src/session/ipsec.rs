//! IPsec: the charon the IPsec sessions share (see `charon`), driven over
//! a VICI connection of the session's own.
//!
//! The connection and its secrets go in over the socket, once it is the
//! session's turn to log in; `initiate` comes
//! back at once, and what follows is told by charon's events and log. The
//! log says when the gateway asks for a one-time code (charon, patched,
//! then reads it from a file) and when it never answered (the backup
//! gateway is tried then, and only then). A login turned down leaves no
//! line to rely on: the IKE_SA is just gone, so while it connects the
//! session looks for it every second.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use tunneldeck_core::ipsec::config::{self as ipsec_config, Gateway, IkeVersion, Platform};
use tunneldeck_core::ipsec::kernel::Kernel;
use tunneldeck_core::ipsec::xfrm;
use tunneldeck_core::ipsec::output::{self as ipsec_out, Line as IpsecLine};
use tunneldeck_core::ipsec::sa::{self, Sa};
use tunneldeck_core::validate::Invalid;
use tunneldeck_core::vici::Message;

use super::charon::{Charons, Login, platform};
use super::*;
use crate::vici::Client;

/// For the user to type a one-time code: charon waits 90 s for it.
const CODE_WAIT: Duration = Duration::from_secs(85);
/// How often the SAs are looked at while none is up.
const LOOK: Duration = Duration::from_secs(1);
/// Looks that found no SA before the attempt counts as over. charon skips
/// an SA it is busy with, so a miss only counts once it has been quiet.
const MISSES: u32 = 3;
const QUIET: Duration = Duration::from_secs(2);
/// For a tunnel that went down to come back on its own.
const BACK: Duration = Duration::from_secs(30);

/// What the tunnel's interface carries at most (Linux): what charon's utun
/// has on macOS.
const XFRM_MTU: u16 = 1400;

/// The connections, by name, and the secrets, as charon is given them.
type Messages = (Vec<(String, Message)>, Vec<Message>);

/// What a session asks of charon: checked when it comes, made into
/// messages once the session has its place and its turn.
pub(super) struct Plan {
    id: String,
    pub(super) gateway: Gateway,
    pub(super) username: Secret,
    pub(super) password: Secret,
    pub(super) psk: Secret,
}

impl Plan {
    pub(super) fn new(id: &str, gateway: Gateway, username: Secret, password: Secret, psk: Secret) -> Result<Self, Invalid> {
        let plan = Self { id: id.to_owned(), gateway, username, password, psk };
        plan.messages(0)?;
        Ok(plan)
    }

    /// The names of its connections in charon, in the order they are tried:
    /// `<id>`, then `<id>-bkp`.
    pub(super) fn conns(&self) -> Vec<String> {
        self.gateway.hosts(&self.id).into_iter().map(|(name, _)| name).collect()
    }

    /// The connections and the secrets, for the tunnel in this place.
    fn messages(&self, slot: u8) -> Result<Messages, Invalid> {
        ipsec_config::secret("password", self.password.expose())?;
        ipsec_config::secret("psk", self.psk.expose())?;
        let user = self.username.expose();
        let conns = self
            .gateway
            .hosts(&self.id)
            .into_iter()
            .map(|(name, host)| self.gateway.conn(&name, &host, user, platform(slot)).map(|m| (name, m)))
            .collect::<Result<_, _>>()?;
        let login = ipsec_config::login(&self.id, self.gateway.ike_version, user, &self.password);
        Ok((conns, vec![ipsec_config::psk(&self.id, self.gateway.identity(user), &self.psk), login]))
    }
}

#[derive(Default)]
struct Ipsec {
    /// The line being logged.
    partial: Vec<u8>,
    /// The connections, and the one being tried.
    names: Vec<String>,
    attempt: usize,
    local: Option<Ipv4Addr>,
    code_until: Option<u64>,
    /// Where a code was written, to be removed should charon not take it.
    code_file: Option<PathBuf>,
    /// What went wrong last, said when the attempt turns out to be over.
    last_error: Option<String>,
    /// `last_error` is the gateway refusing the credentials.
    refused: bool,
    /// A gateway asked for the username in this attempt at connecting.
    user_asked: bool,
    /// The gateway asked for a code that charon never said it waits for:
    /// one without the patch, which cannot pass a code on.
    code_prompt: Option<String>,
    misses: u32,
    /// When charon last logged something: busy, then.
    last_output: Option<Instant>,
    /// Since when the tunnel is down, while it may come back.
    down_since: Option<Instant>,
    reconciled: Option<Instant>,
    /// The turn to log in, held until the tunnel is up or the attempt over.
    login: Option<Login>,
    /// The address the service gave the tunnel's interface (Linux).
    addressed: Option<Ipv4Addr>,
}

/// The code, for charon alone: `/etc` is root's, and the file is new.
fn write_code(path: &Path, code: &Secret) -> io::Result<()> {
    let _ = fs::remove_file(path);
    let mut file =
        fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(path)?;
    file.write_all(Zeroizing::new(format!("{}\n", code.expose())).as_bytes())
}

impl Session {
    pub(super) async fn converse_ipsec(
        &mut self,
        mut output: Output,
        plan: Option<Box<Plan>>,
        exited: &mut oneshot::Receiver<String>,
    ) -> End {
        let id = self.entry.id.clone();
        let mut st = Ipsec { names: vec![id.clone(), format!("{id}-bkp")], ..Ipsec::default() };
        let io = match self.reach(exited).await {
            Ok(io) => io,
            Err(End::Stop) => {
                self.leave_charon(None, &mut st).await;
                return End::Stop;
            }
            Err(end) => return end,
        };
        let mut vici = Client::new(io);
        let begun = match plan {
            Some(plan) => match self.take_turn(&mut st, exited).await {
                Ok(()) => self.load(&mut vici, plan, &mut st).await,
                Err(end) => return self.end_ipsec(end, &mut output, &mut vici, &mut st, exited).await,
            },
            None => self.take_back(&mut vici, &mut st).await,
        };
        if !begun {
            return self.end_ipsec(End::Stop, &mut output, &mut vici, &mut st, exited).await;
        }
        let mut tick = interval(LOOK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let end = loop {
            tokio::select! {
                chunk = output.recv() => match chunk {
                    Some(bytes) => {
                        if !self.on_ipsec_output(&bytes, &mut vici, &mut st).await {
                            break End::Stop;
                        }
                    }
                    None => break End::Lost,
                },
                event = vici.event() => match event {
                    Some((name, message)) => {
                        if !self.on_ipsec_event(&name, &message, &mut st).await {
                            break End::Stop;
                        }
                    }
                    None => break End::Lost,
                },
                Some(code) = self.answers.recv(), if st.code_until.is_some() => {
                    st.code_until = None;
                    let path = self.mgr.launcher.otp_file(&self.mgr.layout);
                    if let Err(e) = write_code(&path, &code) {
                        self.fail(format!("could not give charon the code: {e}"));
                        break End::Stop;
                    }
                    st.code_file = Some(path);
                    st.misses = 0;
                    self.set_state(SessionState::Connecting { step: "AUTH".into() });
                }
                why = &mut *exited => break End::Exited(why.unwrap_or_else(|_| "charon ended".into())),
                _ = self.stop.changed() => break End::Stop,
                _ = tick.tick() => {
                    if !self.on_ipsec_tick(&mut vici, &mut st).await {
                        break End::Stop;
                    }
                }
            }
        };
        self.end_ipsec(end, &mut output, &mut vici, &mut st, exited).await
    }

    /// Waits for the session's turn to log in: charon reads a one-time code
    /// from one file, whoever it is for.
    async fn take_turn(&mut self, st: &mut Ipsec, exited: &mut oneshot::Receiver<String>) -> Result<(), End> {
        if self.mgr.charon.busy() {
            self.set_state(SessionState::Connecting { step: "QUEUE".into() });
        }
        tokio::select! {
            login = Charons::login(&self.mgr, &self.entry.id) => {
                st.login = Some(login);
                Ok(())
            }
            why = &mut *exited => Err(End::Exited(why.unwrap_or_else(|_| "charon ended".into()))),
            _ = self.stop.changed() => Err(End::Stop),
        }
    }

    async fn initiate(&mut self, vici: &mut Client, st: &mut Ipsec) -> bool {
        let name = st.names[st.attempt].clone();
        let request = Message::new().with("child", name.as_str()).with("ike", name.as_str()).with("timeout", "-1");
        match vici.command("initiate", request).await {
            Ok(_) => {
                st.misses = 0;
                st.last_error = None;
                st.refused = false;
                st.code_prompt = None;
                self.set_state(SessionState::Connecting { step: "WAIT".into() });
                true
            }
            Err(e) => {
                self.fail(format!("charon would not start the connection: {e}"));
                false
            }
        }
    }

    /// `false` to stop.
    async fn load(&mut self, vici: &mut Client, plan: Box<Plan>, st: &mut Ipsec) -> bool {
        for event in ["ike-updown", "child-updown", "list-sa"] {
            if let Err(e) = vici.register(event).await {
                self.fail(e);
                return false;
            }
        }
        let (conns, shared) = match plan.messages(self.entry.slot.unwrap_or(0)) {
            Ok(messages) => messages,
            Err(e) => {
                self.fail(e.to_string());
                return false;
            }
        };
        drop(plan);
        for secret in shared {
            if let Err(e) = vici.command("load-shared", secret).await {
                self.fail(format!("charon refused a secret: {e}"));
                return false;
            }
        }
        st.names = conns.iter().map(|(name, _)| name.clone()).collect();
        for (_, conn) in conns {
            if let Err(e) = vici.command("load-conn", conn).await {
                self.fail(format!("charon refused the connection: {e}"));
                return false;
            }
        }
        self.initiate(vici, st).await
    }

    /// After a restart of the service: up only if the tunnel was, and still is.
    async fn take_back(&mut self, vici: &mut Client, st: &mut Ipsec) -> bool {
        for event in ["ike-updown", "child-updown", "list-sa"] {
            if let Err(e) = vici.register(event).await {
                self.fail(e);
                return false;
            }
        }
        let sas = match vici.list_sas().await {
            Ok(sas) => sas,
            Err(e) => {
                self.fail(e);
                return false;
            }
        };
        let up = sas.into_iter().find(|s| s.installed && st.names.contains(&s.conn));
        match (up, self.entry.applied.iface.clone()) {
            (Some(sa), Some(iface)) => {
                self.device = Some(iface);
                self.on_ipsec_up(&sa, st).await
            }
            _ => {
                self.fail("the service restarted while it was connecting: connect again");
                false
            }
        }
    }

    async fn on_ipsec_up(&mut self, sa: &Sa, st: &mut Ipsec) -> bool {
        st.misses = 0;
        st.down_since = None;
        st.last_error = None;
        st.refused = false;
        // logged in: the next one may
        st.login = None;
        if let Some(ip) = sa.vips.first() {
            st.local = Some(*ip);
        }
        let slot = self.entry.slot.unwrap_or(0);
        if let (Platform::Linux { if_id }, Some(vip)) = (platform(slot), sa.vips.first().copied()) {
            // charon has one place for every address: the service gives
            // each tunnel's interface its own
            let (name, net) = (xfrm(slot).0, self.mgr.net.clone());
            let again = st.addressed.is_some_and(|old| old != vip);
            let iface = name.clone();
            let done = blocking(move || {
                if again {
                    // a new address after a new login: the old one goes
                    net.add_xfrm(&iface, if_id)?;
                }
                net.set_address(&iface, vip, XFRM_MTU)
            })
            .await;
            if let Err(e) = done {
                self.fail(format!("cannot give the tunnel its address: {e}"));
                return false;
            }
            st.addressed = Some(vip);
            self.device = Some(name);
        }
        let if_id = match platform(slot) {
            Platform::Linux { if_id } => if_id,
            Platform::MacOs => 0,
        };
        let kernel = Kernel::of(sa).map(|k| Kernel { if_id, ..k });
        if kernel.is_some() && kernel != self.entry.ipsec {
            self.entry.ipsec = kernel;
            if let Err(e) = self.save() {
                eprintln!("{}: journal: {e}", self.entry.id);
            }
        }
        self.servers = sa.remote_host.into_iter().collect();
        let pushed = sa.pushed();
        self.entry.pushed = Some(pushed.clone());
        self.update(|i| i.pushed = Some(pushed));
        st.reconciled = Some(Instant::now());
        if sa.conn.ends_with("-bkp")
            && let Some(backup) = self.backup_gateway.clone()
        {
            self.gateway = Some(backup);
        }
        self.on_connected(st.local).await
    }

    /// `false` to stop.
    async fn on_ipsec_output(&mut self, bytes: &[u8], vici: &mut Client, st: &mut Ipsec) -> bool {
        st.last_output = Some(Instant::now());
        st.partial.extend_from_slice(bytes);
        while let Some(i) = st.partial.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = st.partial.drain(..=i).collect();
            if !self.on_ipsec_line(&String::from_utf8_lossy(&line), vici, st).await {
                return false;
            }
        }
        // a line with no end would grow for ever
        if st.partial.len() > 64 * 1024 {
            st.partial.clear();
        }
        true
    }

    /// `false` to stop.
    async fn on_ipsec_line(&mut self, line: &str, vici: &mut Client, st: &mut Ipsec) -> bool {
        match ipsec_out::parse(line) {
            IpsecLine::CodePrompt(prompt) if st.code_until.is_none() => st.code_prompt = Some(prompt),
            IpsecLine::CodeAsked => {
                st.code_prompt = None;
                let until = tunneldeck_core::session::now() + CODE_WAIT.as_secs();
                st.code_until = Some(until);
                self.set_state(SessionState::NeedsCode { until, kind: None, prompt: None });
            }
            IpsecLine::CodeTimedOut => {
                self.fail("no code came in time");
                return false;
            }
            // it would start over, and the gateway send another code
            IpsecLine::LoginTimedOut if !self.connected => {
                self.fail(if st.code_file.is_some() {
                    "the code came too late: charon gave up on the login"
                } else {
                    "the gateway did not finish the login in time"
                });
                return false;
            }
            IpsecLine::Tun(name) => self.device = Some(name),
            IpsecLine::VirtualIp(ip) => {
                st.local = Some(ip);
                // the tunnel may be up already: its events come on the
                // socket, this line from a file read behind them
                if !self.connected && st.down_since.is_none() {
                    self.set_state(SessionState::Connecting { step: "ASSIGN_IP".into() });
                }
            }
            IpsecLine::NoAnswer if !self.connected && st.down_since.is_none() => {
                if st.attempt + 1 < st.names.len() {
                    st.attempt += 1;
                    eprintln!("{}: the gateway did not answer, trying the backup", self.entry.id);
                    return self.initiate(vici, st).await;
                }
                // one that answered, took the key and then the username is no
                // gateway out of reach: more likely an account it does not know
                self.fail(if st.user_asked {
                    "the gateway stopped answering after the username: is the account allowed on this VPN?"
                } else if st.names.len() > 1 {
                    "neither gateway answered"
                } else {
                    "the gateway did not answer"
                });
                return false;
            }
            IpsecLine::UserAsked => st.user_asked = true,
            IpsecLine::Refused => {
                // said last: what came before it tells more
                st.last_error.get_or_insert_with(|| "the gateway refused the username, password or code".into());
                st.refused = true;
            }
            IpsecLine::WrongKey => {
                st.last_error = Some("the pre-shared key is not the gateway's".into());
                st.refused = true;
            }
            // charon would keep the login, with nothing to put in it
            IpsecLine::NoTunnel if !self.connected && st.down_since.is_none() => {
                let why = st.last_error.take().unwrap_or_else(|| "no reason given".into());
                self.fail(format!("logged in, but the gateway gave no tunnel: {why}"));
                return false;
            }
            IpsecLine::Failed(text) => {
                eprintln!("{}: charon: {text}", self.entry.id);
                st.last_error = Some(text);
                st.refused = false;
            }
            _ => {}
        }
        true
    }

    /// `false` to stop.
    async fn on_ipsec_event(&mut self, name: &str, message: &Message, st: &mut Ipsec) -> bool {
        if !matches!(name, "ike-updown" | "child-updown") {
            return true;
        }
        let (up, sas) = sa::updown(message);
        let Some(sa) = sas.into_iter().find(|s| st.names.contains(&s.conn)) else { return true };
        if up {
            if name == "child-updown" && sa.installed {
                return self.on_ipsec_up(&sa, st).await;
            }
            return true;
        }
        if self.connected {
            // perhaps a rekeying; the session waits for it to come back
            self.connected = false;
            st.down_since = Some(Instant::now());
            self.set_state(SessionState::Reconnecting { reason: "the tunnel went down".into() });
        }
        true
    }

    /// `false` to stop.
    async fn on_ipsec_tick(&mut self, vici: &mut Client, st: &mut Ipsec) -> bool {
        if st.code_until.is_some_and(|until| tunneldeck_core::session::now() > until) {
            self.fail("no code came in time");
            return false;
        }
        if self.connected {
            if st.reconciled.is_none_or(|t| t.elapsed() >= RECONCILE) {
                st.reconciled = Some(Instant::now());
                if !self.entry.routing.is_discovery() {
                    self.reconcile().await;
                }
            }
            return true;
        }
        // charon holds the SA while it waits for the code, and until it reads
        // the file (every 2 s, removing it): it would look gone
        if st.code_until.is_some() || st.code_file.as_deref().is_some_and(Path::exists) {
            return true;
        }
        let sas = match vici.list_sas().await {
            Ok(sas) => sas,
            Err(e) => {
                self.fail(e);
                return false;
            }
        };
        let ours: Vec<Sa> = sas.into_iter().filter(|s| st.names.contains(&s.conn)).collect();
        if let Some(sa) = ours.iter().find(|s| s.installed) {
            // came up, or back, without a word
            return self.on_ipsec_up(sa, st).await;
        }
        if let Some(since) = st.down_since {
            if since.elapsed() > BACK || ours.is_empty() {
                self.fail("the tunnel went down and did not come back");
                return false;
            }
            return true;
        }
        let busy = st.last_output.is_some_and(|t| t.elapsed() < QUIET);
        st.misses = match (ours.is_empty(), busy) {
            (false, _) => 0,
            (true, true) => st.misses,
            (true, false) => st.misses + 1,
        };
        if st.misses >= MISSES {
            // trying again would only have the gateway send another code
            if let Some(prompt) = st.code_prompt.take() {
                self.refuse(format!(
                    "the gateway asks for a one-time code ({prompt}), which this strongSwan cannot pass on: it needs a build with the code patch"
                ));
                return false;
            }
            // a login the gateway ends without a word is most likely refused
            match st.last_error.take() {
                Some(why) if !st.refused => self.fail(why),
                Some(why) => self.refuse(why),
                None => self.refuse("the gateway ended the login: check the username, password and pre-shared key"),
            }
            return false;
        }
        true
    }

    async fn end_ipsec(
        &mut self,
        end: End,
        output: &mut Output,
        vici: &mut Client,
        st: &mut Ipsec,
        exited: &mut oneshot::Receiver<String>,
    ) -> End {
        let end = match end {
            End::Stop => {
                self.leave_charon(Some(vici), st).await;
                End::Stop
            }
            End::Lost => match timeout(Duration::from_secs(5), &mut *exited).await {
                Ok(why) => End::Exited(why.unwrap_or_else(|_| "charon ended".into())),
                Err(_) => {
                    self.fail("lost track of charon");
                    self.leave_charon(Some(vici), st).await;
                    End::Stop
                }
            },
            // what it logged last may still be on its way, the reason among it
            End::Exited(why) => {
                while let Ok(Some(bytes)) = timeout(Duration::from_millis(500), output.recv()).await {
                    st.partial.extend_from_slice(&bytes);
                }
                for line in String::from_utf8_lossy(&std::mem::take(&mut st.partial)).lines() {
                    if let IpsecLine::Failed(text) = ipsec_out::parse(line) {
                        st.last_error = Some(text);
                        st.refused = false;
                    }
                }
                if !self.stopping
                    && let Some(e) = st.last_error.take()
                {
                    if st.refused {
                        self.refuse(format!("charon: {e}"));
                    } else {
                        self.fail(format!("charon: {e}"));
                    }
                }
                End::Exited(why)
            }
        };
        if let Some(path) = st.code_file.take() {
            let _ = fs::remove_file(path);
        }
        st.login = None;
        end
    }

    /// What charon left in the kernel, once it is gone: one that stops
    /// removes it, one that is killed does not. Never while it, or another
    /// charon, runs: what is there then is theirs.
    pub(super) async fn forget_ipsec(&mut self, kernel: Kernel) {
        let id = self.entry.id.clone();
        if let (Some(pid), Some(started)) = (self.entry.pid, self.entry.started)
            && self.mgr.launcher.alive(pid, started)
        {
            // the other sessions' charon: this one's SAs went when it left
            return;
        }
        if let Some(pid) = self.mgr.launcher.other_charon(&[]) {
            eprintln!("{id}: another charon (pid {pid}) is running, the kernel's SAs are left alone");
            return;
        }
        let net = self.mgr.net.clone();
        if let Err(e) = blocking(move || net.forget_ipsec(&kernel)).await {
            eprintln!("{id}: IPsec in the kernel: {e}");
        }
    }

    /// Up to a charon the session can talk to: the shared one, started if
    /// none runs, or (after a restart of the service) the one that ran.
    pub(super) async fn begin_ipsec(&mut self, plan: Option<Box<Plan>>) -> Result<(oneshot::Receiver<String>, Running), String> {
        let id = self.entry.id.clone();
        let (path, owner) = (self.mgr.layout.log(&id), self.mgr.layout.log_owner);
        let joined = match (&plan, self.entry.pid, self.entry.started) {
            (Some(_), ..) => {
                // the journal knows of it before anything exists
                self.save().map_err(|e| format!("journal: {e}"))?;
                self.make_xfrm().await?;
                let log = self.mgr.launcher.session_log(&path, owner, false).map_err(|e| format!("{}: {e}", path.display()))?;
                Charons::join(&self.mgr, &id, Some(log)).await?
            }
            (None, Some(pid), Some(started)) => {
                // the tunnel matters more than its log
                let log = self.mgr.launcher.session_log(&path, owner, true).ok();
                Charons::adopt(&self.mgr, &id, pid, started, log)?
            }
            (None, ..) => return Err("nothing to take back".into()),
        };
        self.entry.pid = Some(joined.pid);
        self.entry.started = Some(joined.started);
        self.update(|i| i.pid = Some(joined.pid));
        if let Err(e) = self.save() {
            eprintln!("{id}: journal: {e}");
        }
        Ok((joined.exited, Running::Ipsec { output: joined.output, plan }))
    }

    /// The tunnel's XFRM interface, made before anything goes through it
    /// (Linux).
    pub(super) async fn make_xfrm(&mut self) -> Result<(), String> {
        let slot = self.entry.slot.unwrap_or(0);
        let Platform::Linux { if_id } = platform(slot) else { return Ok(()) };
        let (name, net) = (xfrm(slot).0, self.mgr.net.clone());
        blocking(move || net.add_xfrm(&name, if_id)).await.map_err(|e| format!("cannot make the IPsec interface: {e}"))
    }

    /// And taken away once the session is over: charon leaves it (Linux).
    pub(super) async fn drop_xfrm(&mut self) {
        let Some(slot) = self.entry.slot else { return };
        let Platform::Linux { .. } = platform(slot) else { return };
        let (name, net) = (xfrm(slot).0, self.mgr.net.clone());
        if let Err(e) = blocking(move || net.delete_xfrm(&name)).await {
            eprintln!("{}: {e}", self.entry.id);
        }
    }

    /// The routes first, then the session's SAs through VICI (the gateway
    /// hears of it), its connections and its secrets; then its place, and
    /// charon itself when no other session is left on it.
    async fn leave_charon(&mut self, vici: Option<&mut Client>, st: &mut Ipsec) {
        self.stopping = true;
        self.set_state(SessionState::Disconnecting);
        self.teardown().await;
        // charon holds the SA while it waits for a code, and until it reads
        // the file: it would not answer before it gave up
        let waiting = st.code_until.is_some() || st.code_file.as_deref().is_some_and(Path::exists);
        if let Some(path) = st.code_file.take() {
            let _ = fs::remove_file(path);
        }
        let id = self.entry.id.clone();
        if let Some(vici) = vici {
            if !waiting {
                for name in &st.names {
                    let request = Message::new().with("ike", name.as_str()).with("timeout", "3000");
                    let _ = vici.command("terminate", request).await;
                }
            }
            for name in &st.names {
                let _ = vici.command("unload-conn", Message::new().with("name", name.as_str())).await;
            }
            // whichever IKE it was: one taken back does not know
            let [psk, xauth] = ipsec_config::shared_ids(&id, IkeVersion::V1);
            let [_, eap] = ipsec_config::shared_ids(&id, IkeVersion::V2);
            for shared in [psk, xauth, eap] {
                let _ = vici.command("unload-shared", Message::new().with("id", shared.as_str())).await;
            }
        }
        match self.mgr.charon.release(&id) {
            Some((pid, started)) => {
                st.login = None;
                Charons::stop(&self.mgr, pid, started).await;
            }
            // charon goes on waiting for the code, and would take the next
            // session's for this one's
            None if waiting => {
                if let Some(login) = st.login.take() {
                    let left = st.code_until.map_or(0, |until| until.saturating_sub(tunneldeck_core::session::now()));
                    Charons::hold(&self.mgr, login, st.names.clone(), Duration::from_secs(left + 10));
                }
            }
            None => st.login = None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunneldeck_core::ipsec::config::IkeVersion;

    use crate::session::tests::{fixture, routing, state, until};

    pub fn ipsec_request(host: &str, backup: Option<&str>, password: &str) -> StackRequest {
        StackRequest::Ipsec {
            gateway: Gateway {
                ike_version: IkeVersion::V1,
                host: host.into(),
                host_backup: backup.map(str::to_owned),
                local_id: None,
                subnets: vec!["10.50.0.0/16".parse().unwrap()],
                ike: "aes256-sha256-modp2048".into(),
                esp: "aes256-sha1!".into(),
            },
            username: Secret::new("ana"),
            password: Secret::new(password),
            psk: Secret::new("k3y"),
        }
    }

    pub fn ikev2_request(password: &str) -> StackRequest {
        let StackRequest::Ipsec { gateway, username, psk, .. } = ipsec_request("vpn.example.com", None, "") else {
            unreachable!()
        };
        let gateway = Gateway {
            ike_version: IkeVersion::V2,
            local_id: Some("BRANCH_ID".into()),
            ike: "aes128gcm16-prfsha256-ecp384!".into(),
            esp: "aes128gcm16-ecp384!".into(),
            ..gateway
        };
        StackRequest::Ipsec { gateway, username, password: Secret::new(password), psk }
    }

    fn with_dns() -> Routing {
        Routing { dns_servers: vec![Ipv4Addr::new(10, 60, 0, 53)], ..routing() }
    }

    fn failure(s: &SessionInfo) -> &str {
        match &s.state {
            SessionState::Failed { reason } => reason,
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn connects_over_ipsec_and_undoes_it() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), with_dns(), ipsec_request("vpn.example.com", None, "pw")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert_eq!(s.stack, Stack::Ipsec);
        let iface = s.iface.clone().unwrap();
        let charon = f.mgr.layout.shared_charon();
        // on Linux, the interface the session made, which the policies are of
        match platform(0) {
            Platform::Linux { if_id } => {
                assert_eq!((iface.as_str(), f.net.state().xfrm_made), ("tdipsec0", 1));
                // the service gave it the address, not charon
                let conf = fs::read_to_string(&charon.conf).unwrap();
                assert!(conf.contains("install_virtual_ip = no\n"));
                // where Debian's AppArmor profile lets charon in
                assert_eq!(charon.conf.file_name().unwrap(), "charon.tunneldeck.conf");
                assert!(if_id != 0);
                assert_eq!(f.mgr.journal.load_all()[0].ipsec.as_ref().unwrap().if_id, if_id);
            }
            Platform::MacOs => assert!(iface.starts_with("utun"), "{iface}"),
        }
        assert_eq!(s.routes, ["10.50.0.0/16".parse().unwrap(), "10.60.0.53/32".parse().unwrap()]);
        assert_eq!(f.net.state().dns["tunneldeck-acme"].servers, [Ipv4Addr::new(10, 60, 0, 53)]);
        assert_eq!(s.pushed.unwrap().routes, ["10.50.0.0/16".parse().unwrap()]);
        let conf = fs::read_to_string(&charon.conf).unwrap();
        assert!(conf.contains(&format!("unix://{}", charon.vici.display())));
        // its lines in its own log, each naming the connection
        let log = fs::read_to_string(f.mgr.layout.log("acme")).unwrap();
        assert!(log.contains("<acme|") && log.contains("installing new virtual IP") || cfg!(target_os = "linux"), "{log}");

        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;
        assert!(f.net.state().dns.is_empty());
        assert!(!f.net.state().table.routes.iter().any(|r| r.iface == iface));
        assert!(!f.net.state().interfaces.iter().any(|i| i.name == iface));
        assert!(f.mgr.journal.load_all().is_empty());
        assert!(!f.mgr.layout.session_dir("acme").exists());
        // the last one out stops charon and takes its files away
        assert!(![&charon.conf, &charon.vici, &charon.output, &charon.dir].iter().any(|p| p.exists()));
        assert_eq!(f.mgr.charon.pid(), None);
    }

    fn other_request(password: &str) -> StackRequest {
        let StackRequest::Ipsec { gateway, psk, .. } = ipsec_request("vpn.example.org", None, "") else { unreachable!() };
        StackRequest::Ipsec { gateway, username: Secret::new("bruno"), password: Secret::new(password), psk }
    }

    fn other_routing() -> Routing {
        Routing { routes: vec!["10.70.0.0/16".parse().unwrap()], ..routing() }
    }

    #[tokio::test]
    async fn two_at_once_share_one_charon() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), with_dns(), ipsec_request("vpn.example.com", None, "pw")).unwrap();
        f.mgr.connect("beta".into(), "Beta".into(), other_routing(), other_request("pw")).unwrap();
        let a = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        let b = until(&f.mgr, "beta", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        // one charon, a tunnel each: its interface, its address, its routes
        assert_eq!(a.pid, b.pid);
        assert_ne!(a.iface, b.iface);
        assert_eq!(b.routes, ["10.70.0.0/16".parse().unwrap()]);
        let (ia, ib) = (a.iface.clone().unwrap(), b.iface.clone().unwrap());
        {
            let net = f.net.state();
            let address = |name: &str| net.interfaces.iter().find(|i| i.name == name).unwrap().ipv4.clone();
            assert_eq!((address(&ia).len(), address(&ib).len()), (1, 1));
            assert_ne!(address(&ia), address(&ib));
            assert!(net.table.routes.iter().any(|r| r.iface == ib && r.dest == "10.70.0.0/16".parse().unwrap()));
        }
        if let Platform::Linux { .. } = platform(0) {
            assert_eq!((ia.as_str(), ib.as_str()), ("tdipsec0", "tdipsec1"));
            let entries = f.mgr.journal.load_all();
            assert_eq!((entries[0].slot, entries[1].slot), (Some(0), Some(1)));
            assert_ne!(entries[0].ipsec.as_ref().unwrap().if_id, entries[1].ipsec.as_ref().unwrap().if_id);
        }
        // each log has its own lines alone
        let (la, lb) = (fs::read_to_string(f.mgr.layout.log("acme")).unwrap(), fs::read_to_string(f.mgr.layout.log("beta")).unwrap());
        assert!(la.contains("<acme|") && !la.contains("<beta|"), "{la}");
        assert!(lb.contains("<beta|") && !lb.contains("<acme|"), "{lb}");

        // one leaves: the other stays as it was, on the same charon
        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;
        assert!(!f.net.state().interfaces.iter().any(|i| i.name == ia));
        assert!(f.net.state().dns.is_empty());
        // what charon says of the one that left is not the other's
        tokio::time::sleep(Duration::from_millis(300)).await;
        let (la, lb) = (fs::read_to_string(f.mgr.layout.log("acme")).unwrap(), fs::read_to_string(f.mgr.layout.log("beta")).unwrap());
        assert!(la.contains("added vici connection: acme"), "{la}");
        assert!(lb.contains("added vici connection: beta") && !lb.contains("acme"), "{lb}");
        let still = f.mgr.sessions().into_iter().find(|s| s.id == "beta").unwrap();
        assert_eq!((still.state, still.pid, still.routes.len()), (SessionState::Connected, b.pid, 1));
        assert!(f.net.state().table.routes.iter().any(|r| r.iface == ib));
        assert_eq!(f.mgr.charon.pid(), b.pid);
        assert!(f.mgr.layout.shared_charon().conf.exists());
        // and comes back next to it
        f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "pw")).unwrap();
        let again = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert_eq!(again.pid, b.pid);

        for id in ["beta", "acme"] {
            f.mgr.disconnect(id).unwrap();
            until(&f.mgr, id, |s| s.is_none()).await;
        }
        assert_eq!(f.mgr.charon.pid(), None);
        assert!(f.mgr.journal.load_all().is_empty());
        assert!(!f.net.state().interfaces.iter().any(|i| i.name == ib));
        assert!(!f.mgr.layout.shared_charon().conf.exists());
        // a new charon for the next one
        f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "pw")).unwrap();
        let fresh = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert_ne!(fresh.pid, b.pid);
    }

    #[tokio::test]
    async fn logins_go_one_at_a_time() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "code")).unwrap();
        until(&f.mgr, "acme", |s| matches!(state(s), Some(SessionState::NeedsCode { .. }))).await;
        // charon reads the code from one file: the next login waits
        f.mgr.connect("beta".into(), "Beta".into(), other_routing(), other_request("pw")).unwrap();
        let queued = SessionState::Connecting { step: "QUEUE".into() };
        until(&f.mgr, "beta", |s| state(s) == Some(&queued)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(f.mgr.sessions().into_iter().find(|s| s.id == "beta").unwrap().state, queued);
        f.mgr.answer("acme", Secret::new("123456")).unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;
        until(&f.mgr, "beta", |s| state(s) == Some(&SessionState::Connected)).await;

        // one that fails lets the next one in too
        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;
        f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "wrong")).unwrap();
        until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await;
        f.mgr.disconnect("acme").unwrap();
        assert!(!f.mgr.charon.busy());
        // and one that stops waiting for its turn was never in the way
        f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "code")).unwrap();
        until(&f.mgr, "acme", |s| matches!(state(s), Some(SessionState::NeedsCode { .. }))).await;
        f.mgr.connect("gama".into(), "Gama".into(), routing(), other_request("pw")).unwrap();
        until(&f.mgr, "gama", |s| state(s) == Some(&queued)).await;
        f.mgr.disconnect("gama").unwrap();
        until(&f.mgr, "gama", |s| s.is_none()).await;
        let beta = f.mgr.sessions().into_iter().find(|s| s.id == "beta").unwrap();
        assert_eq!(beta.state, SessionState::Connected);
        f.mgr.answer("acme", Secret::new("123456")).unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;
    }

    #[tokio::test]
    async fn one_that_leaves_while_charon_waits_for_its_code_keeps_its_turn() {
        let f = fixture();
        f.mgr.connect("beta".into(), "Beta".into(), other_routing(), other_request("pw")).unwrap();
        until(&f.mgr, "beta", |s| state(s) == Some(&SessionState::Connected)).await;
        f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "code")).unwrap();
        until(&f.mgr, "acme", |s| matches!(state(s), Some(SessionState::NeedsCode { .. }))).await;
        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;
        // charon still reads the code's file, for whoever comes next
        assert!(f.mgr.charon.busy());
        let code = ipsec_request("vpn.example.net", None, "code");
        let StackRequest::Ipsec { gateway, password, psk, .. } = code else { unreachable!() };
        let code = StackRequest::Ipsec { gateway, username: Secret::new("carla"), password, psk };
        f.mgr.connect("gama".into(), "Gama".into(), routing(), code).unwrap();
        let queued = SessionState::Connecting { step: "QUEUE".into() };
        until(&f.mgr, "gama", |s| state(s) == Some(&queued)).await;
        // until it gives up on the one that left: then the next one's code
        // is the next one's
        until(&f.mgr, "gama", |s| matches!(state(s), Some(SessionState::NeedsCode { .. }))).await;
        f.mgr.answer("gama", Secret::new("123456")).unwrap();
        until(&f.mgr, "gama", |s| state(s) == Some(&SessionState::Connected)).await;
        assert_eq!(f.mgr.sessions().into_iter().filter(|s| s.state == SessionState::Connected).count(), 2);
    }

    #[tokio::test]
    async fn a_charon_that_dies_takes_every_tunnel_with_it() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "pw")).unwrap();
        f.mgr.connect("beta".into(), "Beta".into(), other_routing(), other_request("pw")).unwrap();
        let a = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        until(&f.mgr, "beta", |s| state(s) == Some(&SessionState::Connected)).await;
        let entry = f.mgr.journal.load_all().remove(0);
        // kill -9
        f.mgr.launcher.kill(entry.pid.unwrap(), entry.started.unwrap());
        for id in ["acme", "beta"] {
            let s = until(&f.mgr, id, |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
            assert!(matches!(s.state, SessionState::Failed { .. }), "{:?}", s.state);
            f.mgr.disconnect(id).unwrap();
        }
        // what each left in the kernel, and nothing else of them
        assert_eq!(f.net.state().ipsec_forgotten.len(), 2);
        assert!(f.mgr.journal.load_all().is_empty());
        assert!(f.net.state().table.routes.iter().all(|r| Some(&r.iface) != a.iface.as_ref()));
        assert_eq!(f.mgr.charon.pid(), None);
        // the next one starts another
        f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "pw")).unwrap();
        let again = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert_ne!(again.pid, a.pid);
    }

    #[tokio::test]
    async fn keeps_apart_what_charon_could_not_tell_apart() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "pw")).unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;
        let busy = |r: Result<(), ConnectError>, what: &str| {
            assert!(matches!(&r, Err(ConnectError::Busy(e)) if e.contains(what) && e.contains("Acme")), "{r:?}");
        };
        // the same user name with another password
        let other = ipsec_request("vpn.example.org", None, "other");
        busy(f.mgr.connect("beta".into(), "Beta".into(), other_routing(), other), "same user name");
        // the same identity with another key
        let StackRequest::Ipsec { gateway, password, .. } = ipsec_request("vpn.example.org", None, "pw") else { unreachable!() };
        let rekeyed = StackRequest::Ipsec { gateway, username: Secret::new("ana"), password, psk: Secret::new("0ther") };
        busy(f.mgr.connect("beta".into(), "Beta".into(), other_routing(), rekeyed), "same identity");
        // a name the backup of the other would have
        let backed = ipsec_request("vpn.example.org", Some("vpn2.example.org"), "pw");
        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;
        f.mgr.connect("acme".into(), "Acme".into(), routing(), backed).unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;
        busy(f.mgr.connect("acme-bkp".into(), "Beta".into(), other_routing(), other_request("pw")), "under a name");
        // nothing of the refused ones was left
        assert_eq!(f.mgr.sessions().len(), 1);
        assert_eq!(f.mgr.journal.load_all().len(), 1);
        // the same secrets are no trouble: either one's will do
        f.mgr.connect("beta".into(), "Beta".into(), other_routing(), ipsec_request("vpn.example.org", None, "pw")).unwrap();
        until(&f.mgr, "beta", |s| state(s) == Some(&SessionState::Connected)).await;
    }

    #[tokio::test]
    async fn connects_over_ikev2_and_says_what_failed() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), ikev2_request("pw")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert_eq!(s.routes, ["10.50.0.0/16".parse().unwrap()]);
        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;

        for (password, why, refused) in [
            ("wrong", "refused the username, password", true),
            ("wrong-psk", "pre-shared key is not the gateway's", true),
            ("no-child", "gave no tunnel: received TS_UNACCEPTABLE", false),
            ("mute", "stopped answering after the username", false),
        ] {
            f.mgr.connect("acme".into(), "Acme".into(), routing(), ikev2_request(password)).unwrap();
            let s = until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
            assert!(failure(&s).contains(why), "{s:?}");
            assert_eq!(s.refused, refused, "{password}");
            assert!(f.mgr.journal.load_all().is_empty());
            f.mgr.disconnect("acme").unwrap();
            until(&f.mgr, "acme", |s| s.is_none()).await;
        }
    }

    #[tokio::test]
    async fn stays_connected_when_the_log_comes_late() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "late-log")).unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        // the line that the address is being installed, read after the event
        tokio::time::sleep(Duration::from_millis(600)).await;
        let s = f.mgr.sessions().into_iter().find(|s| s.id == "acme").unwrap();
        assert_eq!(s.state, SessionState::Connected);
        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;
    }

    #[tokio::test]
    async fn writes_the_code_for_charon() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "code")).unwrap();
        let s = until(&f.mgr, "acme", |s| matches!(state(s), Some(SessionState::NeedsCode { .. }))).await.unwrap();
        let SessionState::NeedsCode { until: deadline, .. } = s.state else { unreachable!() };
        assert!(deadline > tunneldeck_core::session::now() + 80);
        f.mgr.answer("acme", Secret::new("123456")).unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;
        // charon took it
        assert!(!f.mgr.launcher.otp_file(&f.mgr.layout).exists());
        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;

        f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "code")).unwrap();
        until(&f.mgr, "acme", |s| matches!(state(s), Some(SessionState::NeedsCode { .. }))).await;
        f.mgr.answer("acme", Secret::new("654321")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        assert!(failure(&s).contains("pre-shared key"), "{s:?}");
        assert!(s.refused);
        assert!(f.mgr.journal.load_all().is_empty());
        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;

        // a charon with the 30 s it has by default starts over meanwhile
        f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "late")).unwrap();
        until(&f.mgr, "acme", |s| matches!(state(s), Some(SessionState::NeedsCode { .. }))).await;
        f.mgr.answer("acme", Secret::new("123456")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        assert_eq!(failure(&s), "the code came too late: charon gave up on the login");
    }

    #[tokio::test]
    async fn tries_the_backup_only_when_the_gateway_is_silent() {
        let f = fixture();
        let req = ipsec_request("down.example.com", Some("vpn.example.com"), "pw");
        f.mgr.connect("acme".into(), "Acme".into(), routing(), req).unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;
        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;

        let req = ipsec_request("down.example.com", Some("down.example.org"), "pw");
        f.mgr.connect("acme".into(), "Acme".into(), routing(), req).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        assert_eq!(failure(&s), "neither gateway answered");
        // a gateway that does not answer is tried again
        assert!(!s.refused);
        f.mgr.disconnect("acme").unwrap();

        // turned down: the backup would say the same
        let done = f.net.state().done.len();
        let req = ipsec_request("vpn.example.com", Some("down.example.org"), "wrong");
        f.mgr.connect("acme".into(), "Acme".into(), routing(), req).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        assert!(failure(&s).contains("pre-shared key"), "{s:?}");
        assert!(s.refused);
        assert_eq!(f.net.state().done.len(), done);
        assert!(f.mgr.journal.load_all().is_empty());
    }

    #[tokio::test]
    async fn explains_a_code_this_charon_cannot_pass_on() {
        let f = fixture();
        let req = ipsec_request("vpn.example.com", None, "code-unpatched");
        f.mgr.connect("acme".into(), "Acme".into(), routing(), req).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        assert!(failure(&s).contains("one-time code (Email Code)"), "{s:?}");
        assert!(failure(&s).contains("code patch"), "{s:?}");
        // not tried again: each attempt would bring another code
        assert!(s.refused);
        assert!(f.mgr.journal.load_all().is_empty());
    }

    #[tokio::test]
    async fn removes_what_a_killed_charon_left_in_the_kernel() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "pw")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        let entry = f.mgr.journal.load_all().remove(0);
        let kernel = entry.ipsec.clone().unwrap();
        assert_eq!((kernel.local, kernel.remote), ("192.0.2.10".parse().unwrap(), "198.51.100.1".parse().unwrap()));
        assert_eq!(kernel.remote_ts, ["10.50.0.0/16".parse().unwrap()]);
        assert!(s.iface.is_some());
        // kill -9
        f.mgr.launcher.kill(entry.pid.unwrap(), entry.started.unwrap());
        let s = until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        assert!(matches!(s.state, SessionState::Failed { .. }), "{:?}", s.state);
        assert_eq!(f.net.state().ipsec_forgotten, std::slice::from_ref(&kernel));
        assert!(f.mgr.journal.load_all().is_empty());
        f.mgr.disconnect("acme").unwrap();

        // the scripts' charon came up meanwhile: what is in the kernel may be its
        f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "pw")).unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;
        let entry = f.mgr.journal.load_all().remove(0);
        let Launcher::Sim(sim) = &f.mgr.launcher else { unreachable!() };
        sim.foreign_charon.store(4242, std::sync::atomic::Ordering::Relaxed);
        f.mgr.launcher.kill(entry.pid.unwrap(), entry.started.unwrap());
        until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await;
        assert_eq!(f.net.state().ipsec_forgotten.len(), 1);
    }

    #[tokio::test]
    async fn leaves_another_charon_alone() {
        let f = fixture();
        let Launcher::Sim(sim) = &f.mgr.launcher else { unreachable!() };
        sim.foreign_charon.store(4242, std::sync::atomic::Ordering::Relaxed);
        let r = f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "pw"));
        assert!(matches!(&r, Err(ConnectError::Unavailable(e)) if e.contains("4242")), "{r:?}");
        assert!(f.mgr.sessions().is_empty());
        let bad = ipsec_request("vpn.example.com", None, "a\0b");
        assert!(matches!(f.mgr.connect("acme".into(), "Acme".into(), routing(), bad), Err(ConnectError::Refused(_))));
    }

    #[tokio::test]
    async fn takes_a_running_ipsec_back() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "pw")).unwrap();
        let before = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        f.mgr.abandon_all();
        let Launcher::Sim(sim) = &f.mgr.launcher else { unreachable!() };
        let again = Manager::new(f.net.clone(), Launcher::Sim(sim.clone()), f.mgr.layout.clone()).unwrap();
        again.recover().await;
        let s = until(&again, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert_eq!((s.iface, s.routes.len(), s.pid), (before.iface, 1, before.pid));
        let dest = "10.50.0.0/16".parse().unwrap();
        assert_eq!(f.net.state().table.routes.iter().filter(|r| r.dest == dest).count(), 1);
        again.disconnect("acme").unwrap();
        until(&again, "acme", |s| s.is_none()).await;
        assert!(again.journal.load_all().is_empty());
        assert!(f.net.state().table.routes.iter().all(|r| r.dest != dest));
    }

    #[tokio::test]
    async fn takes_two_running_ones_back() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "pw")).unwrap();
        f.mgr.connect("beta".into(), "Beta".into(), other_routing(), other_request("pw")).unwrap();
        let a = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        let b = until(&f.mgr, "beta", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        f.mgr.abandon_all();
        let Launcher::Sim(sim) = &f.mgr.launcher else { unreachable!() };
        let again = Manager::new(f.net.clone(), Launcher::Sim(sim.clone()), f.mgr.layout.clone()).unwrap();
        again.recover().await;
        let a2 = until(&again, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        let b2 = until(&again, "beta", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert_eq!((&a2.iface, a2.pid, &b2.iface, b2.pid), (&a.iface, a.pid, &b.iface, a.pid));
        assert_eq!(again.charon.pid(), a.pid);
        // a third takes a place of its own next to them
        let third = ipsec_request("vpn.example.net", None, "pw");
        let StackRequest::Ipsec { gateway, password, psk, .. } = third else { unreachable!() };
        let third = StackRequest::Ipsec { gateway, username: Secret::new("carla"), password, psk };
        again.connect("gama".into(), "Gama".into(), Routing { routes: vec!["10.80.0.0/16".parse().unwrap()], ..routing() }, third).unwrap();
        let c = until(&again, "gama", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert_eq!(c.pid, a.pid);
        assert!(c.iface != a2.iface && c.iface != b.iface);
        // one taken back leaves as any other, and charon with the last one
        again.disconnect("acme").unwrap();
        until(&again, "acme", |s| s.is_none()).await;
        assert_eq!(again.sessions().into_iter().filter(|s| s.state == SessionState::Connected).count(), 2);
        for id in ["beta", "gama"] {
            again.disconnect(id).unwrap();
            until(&again, id, |s| s.is_none()).await;
        }
        assert_eq!(again.charon.pid(), None);
        assert!(again.journal.load_all().is_empty());
        assert!(!sim_alive(&again, a.pid.unwrap()));
    }

    fn sim_alive(mgr: &Manager, pid: u32) -> bool {
        mgr.launcher.alive(pid, 1)
    }

    #[tokio::test]
    async fn ends_a_tunnel_of_a_charon_of_its_own() {
        // as a service from before the IPsec sessions shared one left it
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "pw")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        f.mgr.abandon_all();
        let old = f.mgr.layout.old_charon("acme");
        let mut entry = f.mgr.journal.load_all().remove(0);
        entry.socket = old.vici.clone();
        entry.slot = None;
        f.mgr.journal.write(&entry).unwrap();
        fs::create_dir_all(old.conf.parent().unwrap()).unwrap();
        fs::write(&old.conf, "x").unwrap();
        let Launcher::Sim(sim) = &f.mgr.launcher else { unreachable!() };
        let again = Manager::new(f.net.clone(), Launcher::Sim(sim.clone()), f.mgr.layout.clone()).unwrap();
        again.recover().await;
        assert!(again.sessions().is_empty());
        assert!(again.journal.load_all().is_empty());
        assert!(!sim_alive(&again, s.pid.unwrap()));
        assert!(!old.conf.exists());
        assert!(f.net.state().table.routes.iter().all(|r| Some(&r.iface) != s.iface.as_ref()));
        // and the shared one starts in its place
        again.connect("acme".into(), "Acme".into(), routing(), ipsec_request("vpn.example.com", None, "pw")).unwrap();
        until(&again, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
    }
}
