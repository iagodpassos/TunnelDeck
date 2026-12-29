//! Cisco Secure Access: openconnect, with the session a SAML login got.
//!
//! The cookie goes on its standard input. It leaves the tunnel's interface
//! to the script it runs, and that script is this program (`vpnc-hook`),
//! which only prints what openconnect gave it on a line marked with the
//! session's nonce: the service sets the interface's address and applies
//! the routes and DNS itself. The nonce keeps a line the gateway had
//! openconnect print from passing for one.

use std::io::Read;

use tunneldeck_core::openconnect::hook::{self, Hook, Reason};
use tunneldeck_core::openconnect::output::{self as ocout, Line as OcLine};
use tunneldeck_core::openconnect::{self, Gateway};

use super::*;

/// The hook's nonce: 128 random bits, in hex.
pub(super) fn nonce() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// What openconnect printed so far that still matters, whatever the
/// protocol it speaks.
#[derive(Default)]
pub(super) struct Openconnect {
    /// The line it is printing.
    pub(super) partial: Vec<u8>,
    /// Whether the tunnel was ever up: a session the gateway stops taking
    /// after that has expired, and a new login brings it back.
    pub(super) was_up: bool,
    /// The first error since it was last up.
    pub(super) error: Option<String>,
}

impl Session {
    /// What openconnect runs at each step of the tunnel: this program, as
    /// the hook that knows the session's nonce.
    pub(super) fn hook_script(&self) -> Result<String, String> {
        let nonce = self.entry.nonce.as_deref().ok_or("no nonce for the hook")?;
        let exe = std::env::current_exe().map_err(|e| format!("cannot find the service's program: {e}"))?;
        openconnect::script(&exe, nonce).map_err(|e| e.to_string())
    }

    pub(super) fn openconnect_args(&self, gateway: &Gateway) -> Result<Vec<String>, String> {
        Ok(gateway.args(&self.hook_script()?))
    }

    pub(super) async fn converse_cisco(
        &mut self,
        input: Option<Input>,
        cookie: Option<Secret>,
        mut output: Output,
        exited: &mut oneshot::Receiver<String>,
    ) -> End {
        let mut st = Openconnect::default();
        if self.adopted {
            let ok = match self.entry.applied.iface.clone() {
                Some(iface) => {
                    self.device = Some(iface);
                    st.was_up = true;
                    self.on_connected(None).await
                }
                None => {
                    self.fail("the service restarted while it was connecting: connect again");
                    false
                }
            };
            if !ok {
                return self.end_openconnect(End::Stop, &mut output, &mut st, exited).await;
            }
        } else {
            self.set_state(SessionState::Connecting { step: "CONNECT".into() });
            let line = cookie.as_ref().map(|c| Zeroizing::new(format!("{}\n", c.expose())));
            let sent = match (input, line) {
                // it reads nothing more: the pipe closes, as after a restart
                (Some(mut w), Some(line)) => send(&mut w, line.as_bytes()).await,
                _ => false,
            };
            if !sent {
                self.fail("could not give openconnect the session");
                return self.end_openconnect(End::Stop, &mut output, &mut st, exited).await;
            }
        }
        drop(cookie);
        let mut tick = interval(RECONCILE);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let end = loop {
            tokio::select! {
                chunk = output.recv() => match chunk {
                    Some(bytes) => {
                        if !self.on_cisco_output(&bytes, &mut st).await {
                            break End::Stop;
                        }
                    }
                    None => break End::Lost,
                },
                why = &mut *exited => break End::Exited(why.unwrap_or_else(|_| "openconnect ended".into())),
                _ = self.stop.changed() => break End::Stop,
                _ = tick.tick() => {
                    if self.connected && !self.entry.routing.is_discovery() {
                        self.reconcile().await;
                    }
                }
            }
        };
        self.end_openconnect(end, &mut output, &mut st, exited).await
    }

    pub(super) async fn end_openconnect(
        &mut self,
        end: End,
        output: &mut Output,
        st: &mut Openconnect,
        exited: &mut oneshot::Receiver<String>,
    ) -> End {
        match end {
            // SIGTERM: it logs out first, which frees the login on the gateway
            End::Stop => {
                self.stop_program(None, exited).await;
                End::Stop
            }
            End::Lost => match timeout(Duration::from_secs(5), &mut *exited).await {
                Ok(why) => End::Exited(why.unwrap_or_else(|_| "openconnect ended".into())),
                Err(_) => {
                    self.fail("lost track of what openconnect prints");
                    self.stop_program(None, exited).await;
                    End::Stop
                }
            },
            // what it printed last may still be on its way, the reason among it
            End::Exited(why) => {
                while let Ok(Some(bytes)) = timeout(Duration::from_millis(500), output.recv()).await {
                    st.partial.extend_from_slice(&bytes);
                }
                for line in String::from_utf8_lossy(&std::mem::take(&mut st.partial)).lines() {
                    self.on_openconnect_message(line, st);
                }
                if !self.stopping
                    && let Some(e) = st.error.take()
                {
                    self.fail(format!("openconnect: {e}"));
                }
                End::Exited(why)
            }
        }
    }

    /// `false` to stop.
    async fn on_cisco_output(&mut self, bytes: &[u8], st: &mut Openconnect) -> bool {
        st.partial.extend_from_slice(bytes);
        while let Some(i) = st.partial.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = st.partial.drain(..=i).collect();
            let line = String::from_utf8_lossy(&line);
            let found = self.entry.nonce.as_deref().and_then(|nonce| hook::find(&line, nonce));
            let ok = match found {
                Some(Ok(hook)) => self.on_hook(hook, st).await,
                Some(Err(e)) => {
                    self.fail(format!("openconnect's hook: {e}"));
                    false
                }
                None => {
                    self.on_openconnect_message(&line, st);
                    true
                }
            };
            if !ok {
                return false;
            }
        }
        // a line with no end would grow for ever
        if st.partial.len() > 64 * 1024 {
            st.partial.clear();
        }
        true
    }

    /// What openconnect itself says. When the gateway refuses the session it
    /// ends by itself. A Cisco session comes from a login in the app, which
    /// does it again when the session has expired; a FortiGate's comes from
    /// the password, and connecting again is all there is to it.
    pub(super) fn on_openconnect_message(&mut self, line: &str, st: &mut Openconnect) {
        let cisco = self.entry.stack == Stack::Cisco;
        let again = if cisco { "sign in again" } else { "connect again" };
        match ocout::parse(line) {
            OcLine::Rejected if st.was_up => {
                self.expired = cisco;
                self.fail(format!("the gateway no longer takes the session: {again}"));
            }
            // a FortiGate's session is seconds old by then: what openconnect
            // said just before tells more
            OcLine::Rejected => match st.error.take().filter(|_| !cisco) {
                Some(e) => self.fail(format!("openconnect: {e}")),
                None => self.fail(format!("the gateway refused the session: {again}")),
            },
            // the login's time is up: the "Session terminated" that follows
            // says no more
            OcLine::TimeLimit => {
                self.expired = cisco;
                self.fail(format!("the login reached the gateway's time limit: {again}"));
            }
            OcLine::Terminated => self.fail("the gateway ended the session"),
            OcLine::BadLogin => self.refuse("the gateway refused the username, password or code"),
            OcLine::Error(text) => {
                eprintln!("{}: openconnect: {text}", self.entry.id);
                st.error.get_or_insert(text);
            }
            OcLine::Other => {}
        }
    }

    /// `false` to stop.
    pub(super) async fn on_hook(&mut self, hook: Hook, st: &mut Openconnect) -> bool {
        match hook.reason {
            Reason::PreInit => true,
            Reason::Connect | Reason::Reconnect => {
                let (Some(iface), Some(address)) = (hook.tundev.clone(), hook.address) else {
                    self.fail("openconnect gave no interface or address for the tunnel");
                    return false;
                };
                let net = self.mgr.net.clone();
                let (name, mtu) = (iface.clone(), hook.mtu);
                if let Err(e) = blocking(move || net.set_address(&name, address, mtu)).await {
                    self.fail(format!("cannot configure {iface}: {e}"));
                    return false;
                }
                self.servers = hook.gateway.into_iter().collect();
                let pushed = hook.pushed();
                self.entry.pushed = Some(pushed.clone());
                self.update(|i| i.pushed = Some(pushed));
                // the gateway's domains, unless the profile names its own; a
                // FortiGate's are followed only when the profile says so
                if self.entry.stack == Stack::Cisco && self.entry.routing.dns_domains.is_empty() {
                    self.entry.routing.dns_domains = hook.domains.clone();
                }
                self.device = Some(iface);
                st.was_up = true;
                st.error = None;
                self.on_connected(Some(address)).await
            }
            Reason::AttemptReconnect => {
                self.connected = false;
                self.set_state(SessionState::Reconnecting { reason: "lost the connection to the gateway".into() });
                true
            }
            // the interface is about to go
            Reason::Disconnect => {
                self.connected = false;
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::tests::{fixture, routing, state, until};

    pub fn cisco_request(cookie: &str) -> StackRequest {
        StackRequest::Cisco {
            gateway: Gateway {
                url: "https://vpn.example.com/corp".into(),
                fingerprint: "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                user_agent: "AnyConnect Darwin_i386 4.7.00136".into(),
                version: "4.7.00136".into(),
            },
            cookie: Secret::new(cookie),
        }
    }

    /// The profile names no DNS domain: the gateway's are used.
    fn no_domains() -> Routing {
        Routing { dns_domains: Vec::new(), ..routing() }
    }

    #[tokio::test]
    async fn connects_through_the_hook_and_undoes_it() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), no_domains(), cisco_request("c00kie")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert_eq!(s.stack, Stack::Cisco);
        let iface = s.iface.clone().unwrap();
        assert!(iface.starts_with("utun"), "{iface}");
        // the address the hook gave, set by the service
        let address = f.net.state().interfaces.iter().find(|i| i.name == iface).unwrap().ipv4.clone();
        assert_eq!(address.len(), 1);
        assert_eq!(address[0].octets()[..2], [10, 96]);
        // the profile's routes, not the gateway's /16 nor its pool
        assert_eq!(s.routes, ["10.50.0.0/16".parse().unwrap(), "10.96.0.53/32".parse().unwrap()]);
        assert_eq!(s.dns_domains, ["sim.example"]);
        assert_eq!(f.net.state().dns["tunneldeck-acme"].servers, [Ipv4Addr::new(10, 96, 0, 53)]);
        assert_eq!(s.pushed.unwrap().routes, ["10.96.0.0/16".parse().unwrap()]);
        let nonce = f.mgr.journal.load_all()[0].nonce.clone().unwrap();
        assert!(openconnect::nonce(&nonce).is_ok());

        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;
        assert!(f.net.state().dns.is_empty());
        assert!(!f.net.state().table.routes.iter().any(|r| r.iface == iface));
        assert!(f.mgr.journal.load_all().is_empty());
        assert!(!f.mgr.layout.session_dir("acme").exists());
    }

    #[tokio::test]
    async fn keeps_the_profiles_domains() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), cisco_request("c00kie")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert_eq!(s.dns_domains, ["corp.example"]);
    }

    #[tokio::test]
    async fn a_session_the_gateway_drops_has_expired() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), cisco_request("expires")).unwrap();
        let s = until(&f.mgr, "acme", |s| matches!(state(s), Some(SessionState::Expired { .. }))).await.unwrap();
        assert_eq!(s.state, SessionState::Expired { reason: "the gateway no longer takes the session: sign in again".into() });
        assert!(f.net.state().dns.is_empty());
        assert!(f.net.state().table.routes.iter().all(|r| !r.iface.starts_with("utun")));
        // the login's time is up, as the gateway says it after ten hours
        f.mgr.connect("gamma".into(), "Gamma".into(), routing(), cisco_request("maxtime")).unwrap();
        let s = until(&f.mgr, "gamma", |s| matches!(state(s), Some(SessionState::Expired { .. }))).await.unwrap();
        assert_eq!(s.state, SessionState::Expired { reason: "the login reached the gateway's time limit: sign in again".into() });
        assert!(!s.refused);
        // one refused from the start only failed
        f.mgr.connect("beta".into(), "Beta".into(), routing(), cisco_request("stale")).unwrap();
        let s = until(&f.mgr, "beta", |s| matches!(state(s), Some(SessionState::Failed { .. }))).await.unwrap();
        assert_eq!(s.state, SessionState::Failed { reason: "the gateway refused the session: sign in again".into() });
    }

    #[tokio::test]
    async fn refuses_what_it_cannot_run_safely() {
        let f = fixture();
        let Launcher::Sim(sim) = &f.mgr.launcher else { unreachable!() };
        sim.foreign_openconnect.store(4242, Ordering::Relaxed);
        let busy = f.mgr.connect("acme".into(), "Acme".into(), routing(), cisco_request("c00kie"));
        assert!(matches!(busy, Err(ConnectError::Unavailable(ref e)) if e.contains("4242")), "{busy:?}");
        sim.foreign_openconnect.store(0, Ordering::Relaxed);
        for cookie in ["", "two words", "line\nbreak"] {
            let bad = f.mgr.connect("acme".into(), "Acme".into(), routing(), cisco_request(cookie));
            assert!(matches!(bad, Err(ConnectError::Refused(_))), "{cookie:?}: {bad:?}");
        }
        let StackRequest::Cisco { mut gateway, cookie } = cisco_request("c00kie") else { unreachable!() };
        gateway.url = "http://vpn.example.com/corp".into();
        let bad = f.mgr.connect("acme".into(), "Acme".into(), routing(), StackRequest::Cisco { gateway, cookie });
        assert!(matches!(bad, Err(ConnectError::Refused(_))), "{bad:?}");
    }

    #[tokio::test]
    async fn takes_a_running_tunnel_back() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), cisco_request("c00kie")).unwrap();
        let before = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        f.mgr.abandon_all();
        f.mgr.recover().await;
        let after = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert_eq!((after.pid, &after.iface, &after.routes), (before.pid, &before.iface, &before.routes));
        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;
        assert!(f.net.state().dns.is_empty());
    }
}
