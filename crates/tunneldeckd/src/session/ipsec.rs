//! IPsec: the session's own charon, driven over VICI.
//!
//! The connection and its secrets go in over the socket; `initiate` comes
//! back at once, and what follows is told by charon's events and log. The
//! log says when the gateway asks for a one-time code (charon, patched,
//! then reads it from a file) and when it never answered (the backup
//! gateway is tried then, and only then). A login turned down leaves no
//! line to rely on: the IKE_SA is just gone, so while it connects the
//! session looks for it every second.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use tunneldeck_core::ipsec::config::{self as ipsec_config, Gateway, Platform};
use tunneldeck_core::ipsec::{XFRM_IF_ID, XFRM_IFACE};
use tunneldeck_core::ipsec::kernel::Kernel;
use tunneldeck_core::ipsec::output::{self as ipsec_out, Line as IpsecLine};
use tunneldeck_core::ipsec::sa::{self, Sa};
use tunneldeck_core::validate::Invalid;
use tunneldeck_core::vici::Message;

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

/// How this system's charon reaches the kernel: on Linux, through the XFRM
/// interface the session makes.
pub(super) fn platform() -> Platform<'static> {
    Platform::here(XFRM_IFACE, XFRM_IF_ID)
}

/// What goes to charon: the connections in the order they are tried
/// (`<id>`, then `<id>-bkp`), and the secrets.
pub(super) struct Plan {
    conns: Vec<(String, Message)>,
    shared: Vec<Message>,
}

impl Plan {
    pub(super) fn new(id: &str, gateway: &Gateway, username: &Secret, password: &Secret, psk: &Secret) -> Result<Self, Invalid> {
        ipsec_config::secret("password", password.expose())?;
        ipsec_config::secret("psk", psk.expose())?;
        let user = username.expose();
        let conns = gateway
            .hosts(id)
            .into_iter()
            .map(|(name, host)| gateway.conn(&name, &host, user, platform()).map(|m| (name, m)))
            .collect::<Result<_, _>>()?;
        let login = ipsec_config::login(id, gateway.ike_version, user, password);
        Ok(Self { conns, shared: vec![ipsec_config::psk(id, psk), login] })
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
        plan: Option<Plan>,
        exited: &mut oneshot::Receiver<String>,
    ) -> End {
        let id = self.entry.id.clone();
        let mut st = Ipsec { names: vec![id.clone(), format!("{id}-bkp")], ..Ipsec::default() };
        let io = match self.reach(exited).await {
            Ok(io) => io,
            Err(End::Stop) => {
                self.stop_program(None, exited).await;
                return End::Stop;
            }
            Err(end) => return end,
        };
        let mut vici = Client::new(io);
        let begun = match plan {
            Some(plan) => self.load(&mut vici, plan, &mut st).await,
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
    async fn load(&mut self, vici: &mut Client, plan: Plan, st: &mut Ipsec) -> bool {
        for event in ["ike-updown", "child-updown", "list-sa"] {
            if let Err(e) = vici.register(event).await {
                self.fail(e);
                return false;
            }
        }
        let Plan { conns, shared } = plan;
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
        if let Some(ip) = sa.vips.first() {
            st.local = Some(*ip);
        }
        let kernel = Kernel::of(sa);
        if kernel.is_some() && kernel != self.entry.ipsec {
            self.entry.ipsec = kernel;
            if let Err(e) = self.save() {
                eprintln!("{}: journal: {e}", self.entry.id);
            }
        }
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
                self.set_state(SessionState::NeedsCode { until });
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
                self.stop_charon(vici, st, exited).await;
                End::Stop
            }
            End::Lost => match timeout(Duration::from_secs(5), &mut *exited).await {
                Ok(why) => End::Exited(why.unwrap_or_else(|_| "charon ended".into())),
                Err(_) => {
                    self.fail("lost track of charon");
                    self.stop_charon(vici, st, exited).await;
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
            eprintln!("{id}: charon is still running, its SAs are left to it");
            return;
        }
        if let Some(pid) = self.mgr.launcher.other_charon() {
            eprintln!("{id}: another charon (pid {pid}) is running, the kernel's SAs are left alone");
            return;
        }
        let net = self.mgr.net.clone();
        if let Err(e) = blocking(move || net.forget_ipsec(&kernel)).await {
            eprintln!("{id}: IPsec in the kernel: {e}");
        }
    }

    /// The XFRM interface, made before charon starts (Linux).
    pub(super) async fn make_xfrm(&mut self) -> Result<(), String> {
        let Platform::Linux { xfrm, if_id } = platform() else { return Ok(()) };
        let net = self.mgr.net.clone();
        blocking(move || net.add_xfrm(xfrm, if_id)).await.map_err(|e| format!("cannot make the IPsec interface: {e}"))
    }

    /// And taken away once charon is gone, which leaves it (Linux).
    pub(super) async fn drop_xfrm(&mut self) {
        let Platform::Linux { xfrm, .. } = platform() else { return };
        if let (Some(pid), Some(started)) = (self.entry.pid, self.entry.started)
            && self.mgr.launcher.alive(pid, started)
        {
            return;
        }
        let net = self.mgr.net.clone();
        if let Err(e) = blocking(move || net.delete_xfrm(xfrm)).await {
            eprintln!("{}: {e}", self.entry.id);
        }
    }

    /// The routes first, then the SAs through VICI (the gateway hears of
    /// it), then charon itself, which takes its interface with it.
    async fn stop_charon(&mut self, vici: &mut Client, st: &Ipsec, exited: &mut oneshot::Receiver<String>) {
        self.stopping = true;
        self.set_state(SessionState::Disconnecting);
        self.teardown().await;
        // while it waits for a code, charon would not answer before it gave up
        if st.code_until.is_none() {
            for name in &st.names {
                let request = Message::new().with("ike", name.as_str()).with("timeout", "3000");
                let _ = vici.command("terminate", request).await;
            }
        }
        self.stop_program(None, exited).await;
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
        // on Linux, the interface the session made, which the policies are of
        match platform() {
            Platform::Linux { xfrm, if_id } => {
                assert_eq!((iface.as_str(), f.net.state().xfrm_made), (xfrm, 1));
                let conf = fs::read_to_string(f.mgr.layout.charon("acme").conf).unwrap();
                assert!(conf.contains(&format!("install_virtual_ip_on = {xfrm}\n")));
                // where Debian's AppArmor profile lets charon in
                let name = f.mgr.layout.charon("acme").conf.file_name().unwrap().to_owned();
                assert_eq!(name, "charon.tunneldeck-acme.conf");
                assert!(if_id != 0);
            }
            Platform::MacOs => assert!(iface.starts_with("utun"), "{iface}"),
        }
        assert_eq!(s.routes, ["10.50.0.0/16".parse().unwrap(), "10.60.0.53/32".parse().unwrap()]);
        assert_eq!(f.net.state().dns["tunneldeck-acme"].servers, [Ipv4Addr::new(10, 60, 0, 53)]);
        assert_eq!(s.pushed.unwrap().routes, ["10.50.0.0/16".parse().unwrap()]);
        let conf = fs::read_to_string(f.mgr.layout.charon("acme").conf).unwrap();
        assert!(conf.contains(&format!("unix://{}", f.mgr.layout.charon("acme").vici.display())));
        // one IPsec connection at a time
        let second = f.mgr.connect("beta".into(), "Beta".into(), routing(), ipsec_request("vpn.example.org", None, "pw"));
        assert!(matches!(second, Err(ConnectError::Busy(_))), "{second:?}");

        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;
        assert!(f.net.state().dns.is_empty());
        assert!(!f.net.state().table.routes.iter().any(|r| r.iface == iface));
        assert!(!f.net.state().interfaces.iter().any(|i| i.name == iface));
        assert!(f.mgr.journal.load_all().is_empty());
        assert!(!f.mgr.layout.session_dir("acme").exists());
        let charon = f.mgr.layout.charon("acme");
        assert!(![charon.conf, charon.vici, charon.output].iter().any(|p| p.exists()));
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
        let SessionState::NeedsCode { until: deadline } = s.state else { unreachable!() };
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
}
