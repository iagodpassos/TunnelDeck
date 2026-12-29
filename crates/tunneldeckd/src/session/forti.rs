//! FortiGate SSL VPN: openconnect, speaking Fortinet's protocol.
//!
//! The password is the first line of its standard input, and a one-time code
//! the next, when the gateway asks for one: openconnect then prints `Code: `
//! with no line break and waits. The tunnel's interface it leaves to its
//! script, which is this program (`vpnc-hook`), as for Cisco Secure Access:
//! the service sets the address and applies the routes and DNS itself.
//!
//! It is told the public key of the gateway's certificate, which the service
//! looked at first: one the system trusts, or one the profile names. That
//! keeps GnuTLS's own list of authorities, a file the user can write on a
//! Mac, from deciding anything for a program that runs as root.

use tunneldeck_core::forti::config::Gateway;
use tunneldeck_core::openconnect::hook;
use tunneldeck_core::openconnect::output::{self as ocout, Line as OcLine};

use super::cisco::Openconnect;
use super::*;
use crate::tls::NoPin;

/// How openconnect asks for the code, at the start of a line it does not end.
const CODE_PROMPT: &str = "Code:";

fn untrusted(digest: &str) -> String {
    format!(
        "the gateway's certificate is not trusted: if this is the right gateway, \
         put {digest} in the item's trusted_cert field"
    )
}

impl Session {
    /// openconnect's command line, once the gateway's certificate passed.
    pub(super) async fn forti_args(&self, gateway: &Gateway) -> Result<Vec<String>, String> {
        let username = self.username.as_ref().ok_or("no username")?;
        let script = self.hook_script()?;
        let (mgr, probed) = (self.mgr.clone(), gateway.clone());
        let pin = match blocking(move || mgr.launcher.pin(&probed)).await {
            Ok(pin) => pin,
            // the words the app knows to offer the certificate by
            Err(NoPin::Untrusted(digest)) => return Err(untrusted(&digest)),
            Err(NoPin::Other(e)) => return Err(e),
        };
        gateway.args(username.expose(), &pin, &script).map_err(|e| e.to_string())
    }

    /// After a restart of the service what it printed went with the old
    /// one: the journal tells how far it got.
    pub(super) async fn converse_forti(
        &mut self,
        mut input: Option<Input>,
        mut output: Output,
        exited: &mut oneshot::Receiver<String>,
    ) -> End {
        let mut st = Openconnect::default();
        // until when a code is awaited
        let mut code_until = None;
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
            self.set_state(SessionState::Connecting { step: "AUTH".into() });
            let line = self.password.as_ref().map(|p| Zeroizing::new(format!("{}\n", p.expose())));
            let sent = match (input.as_mut(), line) {
                (Some(w), Some(line)) => send(w, line.as_bytes()).await,
                _ => false,
            };
            if !sent {
                self.fail("could not give openconnect the password");
                return self.end_openconnect(End::Stop, &mut output, &mut st, exited).await;
            }
        }
        let mut tick = interval(RECONCILE);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let end = loop {
            tokio::select! {
                chunk = output.recv() => match chunk {
                    Some(bytes) => {
                        if !self.on_forti_output(&bytes, &mut st, &mut code_until).await {
                            break End::Stop;
                        }
                    }
                    None => break End::Lost,
                },
                Some(code) = self.answers.recv(), if code_until.is_some() => {
                    code_until = None;
                    let line = Zeroizing::new(format!("{}\n", code.expose()));
                    let sent = match input.as_mut() {
                        Some(w) => send(w, line.as_bytes()).await,
                        None => false,
                    };
                    if !sent {
                        self.fail("could not give openconnect the code");
                        break End::Stop;
                    }
                    self.set_state(SessionState::Connecting { step: "AUTH".into() });
                }
                why = &mut *exited => break End::Exited(why.unwrap_or_else(|_| "openconnect ended".into())),
                _ = self.stop.changed() => break End::Stop,
                _ = tick.tick() => {
                    if code_until.is_some_and(|until| tunneldeck_core::session::now() > until) {
                        self.fail("no code came in time");
                        break End::Stop;
                    }
                    if self.connected && !self.entry.routing.is_discovery() {
                        self.reconcile().await;
                    }
                }
            }
        };
        self.end_openconnect(end, &mut output, &mut st, exited).await
    }

    /// `false` to stop.
    async fn on_forti_output(&mut self, bytes: &[u8], st: &mut Openconnect, code_until: &mut Option<u64>) -> bool {
        st.partial.extend_from_slice(bytes);
        while let Some(i) = st.partial.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = st.partial.drain(..=i).collect();
            let line = String::from_utf8_lossy(&line);
            let found = self.entry.nonce.as_deref().and_then(|nonce| hook::find(&line, nonce));
            match found {
                Some(Ok(hook)) => {
                    if !self.on_hook(hook, st).await {
                        return false;
                    }
                }
                Some(Err(e)) => {
                    self.fail(format!("openconnect's hook: {e}"));
                    return false;
                }
                None => {
                    self.on_openconnect_message(&line, st);
                    // it asks again, and would wait for an answer for ever:
                    // the same password or code would only be refused again
                    if ocout::parse(&line) == OcLine::BadLogin {
                        return false;
                    }
                }
            }
        }
        // a question has no line end
        let asks = st.partial.trim_ascii_start().starts_with(CODE_PROMPT.as_bytes());
        if asks && !self.connected && code_until.is_none() {
            st.partial.clear();
            let until = tunneldeck_core::session::now() + CODE_WAIT.as_secs();
            *code_until = Some(until);
            self.set_state(SessionState::NeedsCode { until, kind: None, prompt: None });
        } else if st.partial.len() > 64 * 1024 {
            // a line with no end would grow for ever
            st.partial.clear();
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::tests::{fixture, request, routing, state, until};

    pub fn forti_request(password: &str) -> StackRequest {
        StackRequest::Forti {
            gateway: Gateway { host: "vpn.example.com".into(), port: 10443, realm: None, trusted_certs: Vec::new() },
            username: Secret::new("ana"),
            password: Secret::new(password),
        }
    }

    const REFUSED: &str = "the gateway refused the username, password or code";

    #[tokio::test]
    async fn connects_a_fortigate_and_undoes_it() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), forti_request("pw")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert_eq!(s.stack, Stack::Forti);
        let iface = s.iface.clone().unwrap();
        assert!(iface.starts_with("utun"), "{iface}");
        // the address the hook gave, set by the service
        let address = f.net.state().interfaces.iter().find(|i| i.name == iface).unwrap().ipv4.clone();
        assert_eq!(address.len(), 1);
        assert_eq!(address[0].octets()[..2], [10, 98]);
        // the gateway's DNS server, through the tunnel, for the profile's domain
        assert_eq!(s.routes, ["10.50.0.0/16".parse().unwrap(), "10.98.0.53/32".parse().unwrap()]);
        assert_eq!(s.dns_domains, ["corp.example"]);
        assert_eq!(f.net.state().dns["tunneldeck-acme"].servers, [Ipv4Addr::new(10, 98, 0, 53)]);
        let pushed = s.pushed.unwrap();
        assert_eq!(pushed.routes, ["10.98.0.0/16".parse().unwrap()]);
        assert_eq!(pushed.domains, ["sim.example"]);
        assert!(!pushed.redirect_gateway);
        // nothing of it is written to a file
        assert!(!f.mgr.layout.session_dir("acme").join("config").exists());
        assert!(f.mgr.journal.load_all()[0].nonce.is_some());

        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;
        assert!(f.net.state().dns.is_empty());
        assert!(!f.net.state().table.routes.iter().any(|r| r.iface == iface));
        assert!(f.mgr.journal.load_all().is_empty());
        assert!(!f.mgr.layout.session_dir("acme").exists());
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

        // a wrong one: openconnect asks again, and the session ends there
        f.mgr.connect("beta".into(), "Beta".into(), Routing::default(), forti_request("code")).unwrap();
        until(&f.mgr, "beta", |s| matches!(state(s), Some(SessionState::NeedsCode { .. }))).await;
        f.mgr.answer("beta", Secret::new("654321")).unwrap();
        let s = until(&f.mgr, "beta", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        assert_eq!(s.state, SessionState::Failed { reason: REFUSED.into() });
        assert!(s.refused);
        let Launcher::Sim(sim) = &f.mgr.launcher else { unreachable!() };
        assert_eq!(sim.running(), 1);
    }

    #[tokio::test]
    async fn a_refused_fortigate_password_fails_once() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), forti_request("wrong")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        assert_eq!(s.state, SessionState::Failed { reason: REFUSED.into() });
        assert!(s.refused);
        assert!(f.net.state().done.is_empty());
        assert!(f.mgr.journal.load_all().is_empty());
        // openconnect was waiting for another password: it is not left there
        let Launcher::Sim(sim) = &f.mgr.launcher else { unreachable!() };
        assert_eq!(sim.running(), 0);
    }

    #[tokio::test]
    async fn says_what_openconnect_said_when_the_gateway_gives_no_tunnel() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), forti_request("options")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        let reason = "openconnect: Fortinet server is rejecting request for connection options";
        assert_eq!(s.state, SessionState::Failed { reason: reason.into() });
        assert!(!s.refused);
    }

    #[tokio::test]
    async fn a_certificate_nobody_trusts_is_shown_and_then_taken() {
        let f = fixture();
        let StackRequest::Forti { gateway, username, password } = forti_request("pw") else { unreachable!() };
        let own = Gateway { host: "selfsigned.example.com".into(), ..gateway };
        let (user, pass) = (username.clone(), password.clone());
        let request = StackRequest::Forti { gateway: own.clone(), username: user, password: pass };
        f.mgr.connect("acme".into(), "Acme".into(), routing(), request).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        let digest = "ab".repeat(32);
        // in the words the app knows to offer the certificate by
        let reason = format!(
            "the gateway's certificate is not trusted: if this is the right gateway, \
             put {digest} in the item's trusted_cert field"
        );
        assert_eq!(s.state, SessionState::Failed { reason });
        // nothing ran
        assert!(s.pid.is_none() && !s.refused);
        f.mgr.disconnect("acme").unwrap();

        // named by the profile: openconnect gets its public key, not the digest
        let trusting = Gateway { trusted_certs: vec![digest.clone()], ..own };
        let request = StackRequest::Forti { gateway: trusting, username, password };
        f.mgr.connect("acme".into(), "Acme".into(), routing(), request).unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;
        let Launcher::Sim(sim) = &f.mgr.launcher else { unreachable!() };
        let args = sim.last_args();
        assert!(args.contains(&format!("--servercert=sha256:{}", "cd".repeat(32))), "{args:?}");
        assert!(args.contains(&"--no-system-trust".to_owned()), "{args:?}");
        assert!(!args.iter().any(|a| a.contains(&digest)), "{args:?}");
        assert_eq!(args.last().unwrap(), "https://selfsigned.example.com:10443");
    }

    #[tokio::test]
    async fn a_gateway_that_names_no_network_takes_all_the_traffic() {
        let f = fixture();
        let follow = Routing { follow: true, ..Default::default() };
        f.mgr.connect("acme".into(), "Acme".into(), follow, forti_request("all")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert!(s.pushed.as_ref().unwrap().redirect_gateway);
        let [low, high] = apply::halves();
        assert!(s.routes.contains(&low) && s.routes.contains(&high), "{:?}", s.routes);
        // the gateway itself stays outside
        let gateway = "198.51.100.8/32".parse().unwrap();
        let outside = f.net.state().table.routes.iter().any(|r| r.dest == gateway && r.iface == "en0");
        assert!(outside, "{:?}", f.net.state().table.routes);
        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;
        assert!(!f.net.state().table.routes.iter().any(|r| r.dest == low || r.dest == high));
    }

    #[tokio::test]
    async fn a_session_the_gateway_drops_only_fails() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), forti_request("expires")).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        // no login of the app's to do again: connecting again is all
        let reason = "the gateway no longer takes the session: connect again".into();
        assert_eq!(s.state, SessionState::Failed { reason });
        assert!(!s.refused);
        assert!(f.net.state().dns.is_empty());
        assert!(f.net.state().table.routes.iter().all(|r| !r.iface.starts_with("utun")));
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

    #[tokio::test]
    async fn ends_a_tunnel_of_the_program_it_no_longer_runs() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), forti_request("pw")).unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;
        // one openvpn makes stays
        f.mgr.connect("beta".into(), "Beta".into(), Routing::default(), request("pw")).unwrap();
        until(&f.mgr, "beta", |s| state(s) == Some(&SessionState::Connected)).await;
        f.mgr.abandon_all();
        // as a version that ran openfortivpn left it: no hook, so no nonce
        let mut old = f.mgr.journal.load_all().into_iter().find(|e| e.id == "acme").unwrap();
        old.nonce = None;
        f.mgr.journal.write(&old).unwrap();
        let Launcher::Sim(sim) = &f.mgr.launcher else { unreachable!() };
        let again = Manager::new(f.net.clone(), Launcher::Sim(sim.clone()), f.mgr.layout.clone()).unwrap();
        again.recover().await;
        until(&again, "beta", |s| state(s) == Some(&SessionState::Connected)).await;
        assert!(again.sessions().iter().all(|s| s.id != "acme"));
        assert!(!again.launcher.alive(old.pid.unwrap(), old.started.unwrap()));
        assert!(f.net.state().dns.is_empty());
        assert!(!f.net.state().table.routes.iter().any(|r| r.dest == "10.50.0.0/16".parse().unwrap()));
        assert_eq!(again.journal.load_all().len(), 1);
    }
}
