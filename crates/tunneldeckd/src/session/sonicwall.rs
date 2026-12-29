//! SonicWall's SSL VPN: the service's own program as the tunnel
//! (`nx-tunnel`, see `crate::nx`), talked to as openfortivpn is.
//!
//! Where to connect and the password go on its standard input from the
//! start, and each code when it asks for one. What it prints tells how the
//! login goes, what the gateway offers and the address the link got: the
//! interface is the one with that address, and the routes and the DNS are
//! applied here as for every other stack.

use tunneldeck_core::session::CodeKind;
use tunneldeck_core::sonicwall::login::CodeKind as Asked;
use tunneldeck_core::sonicwall::output::{self as nxout, Line};

use super::*;

/// How long the interface may take to show the address the gateway gave:
/// `pppd` sets it right after agreeing to it.
const INTERFACE_WAIT: Duration = Duration::from_secs(8);

/// What the tunnel printed so far that still matters.
#[derive(Default)]
struct SonicWall {
    /// The line it is printing.
    partial: Vec<u8>,
    /// The authenticator's code the client sent along, until it is used.
    code: Option<Secret>,
    /// A code to write to the tunnel, once its request was read.
    send: Option<Secret>,
    /// Until when a code is awaited.
    code_until: Option<u64>,
    last_error: Option<String>,
}

impl Session {
    pub(super) async fn converse_sonicwall(
        &mut self,
        mut input: Option<Input>,
        start: Option<(String, Option<Secret>)>,
        mut output: Output,
        exited: &mut oneshot::Receiver<String>,
    ) -> End {
        let mut st = SonicWall::default();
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
                return self.end_sonicwall(End::Stop, &mut output, &mut st, exited).await;
            }
        } else {
            self.set_state(SessionState::Connecting { step: "AUTH".into() });
            let lines = start.zip(self.password.as_ref()).map(|((start, code), password)| {
                st.code = code;
                Zeroizing::new(format!("{start}\n{}\n", password.expose()))
            });
            let sent = match (input.as_mut(), lines) {
                (Some(w), Some(lines)) => send(w, lines.as_bytes()).await,
                _ => false,
            };
            if !sent {
                self.fail("could not tell the SonicWall tunnel where to connect");
                return self.end_sonicwall(End::Stop, &mut output, &mut st, exited).await;
            }
        }
        let mut tick = interval(RECONCILE);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let end = loop {
            if let Some(code) = st.send.take() {
                let line = Zeroizing::new(format!("{}\n", code.expose()));
                let sent = match input.as_mut() {
                    Some(w) => send(w, line.as_bytes()).await,
                    None => false,
                };
                if !sent {
                    self.fail("could not give the SonicWall tunnel the code");
                    break End::Stop;
                }
                self.set_state(SessionState::Connecting { step: "AUTH".into() });
            }
            tokio::select! {
                chunk = output.recv() => match chunk {
                    Some(bytes) => {
                        if !self.on_sonicwall_output(&bytes, &mut st).await {
                            break End::Stop;
                        }
                    }
                    None => break End::Lost,
                },
                Some(code) = self.answers.recv(), if st.code_until.is_some() => {
                    st.code_until = None;
                    st.send = Some(code);
                }
                why = &mut *exited => break End::Exited(why.unwrap_or_else(|_| "the SonicWall tunnel ended".into())),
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
        self.end_sonicwall(end, &mut output, &mut st, exited).await
    }

    async fn end_sonicwall(
        &mut self,
        end: End,
        output: &mut Output,
        st: &mut SonicWall,
        exited: &mut oneshot::Receiver<String>,
    ) -> End {
        match end {
            End::Stop => {
                self.stop_program(None, exited).await;
                End::Stop
            }
            End::Lost => match timeout(Duration::from_secs(5), &mut *exited).await {
                Ok(why) => End::Exited(why.unwrap_or_else(|_| "the SonicWall tunnel ended".into())),
                Err(_) => {
                    self.fail("lost track of what the SonicWall tunnel prints");
                    self.stop_program(None, exited).await;
                    End::Stop
                }
            },
            // what it printed last may still be on its way, the reason among it
            End::Exited(why) => {
                while let Ok(Some(bytes)) = timeout(Duration::from_millis(500), output.recv()).await {
                    self.on_sonicwall_output(&bytes, st).await;
                }
                if !self.stopping
                    && let Some(e) = st.last_error.take()
                {
                    self.fail(e);
                }
                End::Exited(why)
            }
        }
    }

    /// `false` to stop.
    async fn on_sonicwall_output(&mut self, bytes: &[u8], st: &mut SonicWall) -> bool {
        st.partial.extend_from_slice(bytes);
        while let Some(i) = st.partial.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = st.partial.drain(..=i).collect();
            if !self.on_sonicwall_line(&String::from_utf8_lossy(&line), st).await {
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
    async fn on_sonicwall_line(&mut self, line: &str, st: &mut SonicWall) -> bool {
        match nxout::parse(line) {
            Line::Login => self.set_state(SessionState::Connecting { step: "AUTH".into() }),
            Line::Code { kind, prompt } => match st.code.take() {
                // the one that came with the request answers the first one asked
                Some(code) => st.send = Some(code),
                None => {
                    let until = tunneldeck_core::session::now() + CODE_WAIT.as_secs();
                    st.code_until = Some(until);
                    let kind = matches!(kind, Asked::Totp).then_some(CodeKind::Totp);
                    self.set_state(SessionState::NeedsCode { until, kind, prompt });
                }
            },
            Line::Refused(said) => self.refuse(format!("the gateway refused the login: {said}")),
            Line::Unbound => self.refuse(
                "no authenticator app is bound to this user yet: sign in to the gateway's portal once to bind one",
            ),
            Line::Untrusted(d) => self.fail(format!(
                "the gateway's certificate is not trusted: if this is the right gateway, \
                 put {d} in the item's trusted_cert field"
            )),
            Line::Offer(pushed) => {
                self.entry.pushed = Some(pushed.clone());
                self.update(|i| i.pushed = Some(pushed));
                self.set_state(SessionState::Connecting { step: "ASSIGN_IP".into() });
            }
            Line::Address(local) => return self.on_sonicwall_address(local).await,
            Line::Expired => self.fail("the gateway no longer takes the session: connect again"),
            Line::Error(text) => {
                eprintln!("{}: SonicWall tunnel: {text}", self.entry.id);
                st.last_error = Some(text);
            }
            Line::Note(_) | Line::Other => {}
        }
        true
    }

    /// The link agreed to an address: the interface that has it is the
    /// tunnel's, a moment later.
    async fn on_sonicwall_address(&mut self, local: Ipv4Addr) -> bool {
        let deadline = tokio::time::Instant::now() + INTERFACE_WAIT;
        loop {
            let net = self.mgr.net.clone();
            let interfaces = blocking(move || net.interfaces()).await.unwrap_or_default();
            if interfaces.iter().any(|i| i.ipv4.contains(&local)) || tokio::time::Instant::now() >= deadline {
                return self.on_connected(Some(local)).await;
            }
            sleep(Duration::from_millis(200)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use tunneldeck_core::sonicwall::Gateway;

    use super::super::tests::*;
    use super::*;

    fn request(password: &str, code: Option<&str>, trusted: bool) -> StackRequest {
        StackRequest::SonicWall {
            gateway: Gateway {
                host: "vpn.example.com".into(),
                port: 4433,
                domain: "LocalDomain".into(),
                trusted_certs: if trusted { vec!["ab".repeat(32)] } else { Vec::new() },
            },
            username: Secret::new("ana"),
            password: Secret::new(password),
            code: code.map(Secret::new),
        }
    }

    #[tokio::test]
    async fn connects_a_sonicwall_and_undoes_it() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), request("pw", None, false)).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert_eq!(s.stack, Stack::SonicWall);
        let iface = s.iface.clone().unwrap();
        assert!(iface.starts_with("ppp"), "{iface}");
        // the profile's network, and the gateway's DNS server through the tunnel
        assert_eq!(s.routes, ["10.50.0.0/16".parse().unwrap(), "10.97.0.53/32".parse().unwrap()]);
        assert_eq!(f.net.state().dns["tunneldeck-acme"].servers, [Ipv4Addr::new(10, 97, 0, 53)]);
        let pushed = s.pushed.unwrap();
        assert_eq!(pushed.routes, ["10.97.0.0/16".parse().unwrap()]);
        assert_eq!(pushed.domains, ["sim.example"]);

        f.mgr.disconnect("acme").unwrap();
        until(&f.mgr, "acme", |s| s.is_none()).await;
        assert!(f.net.state().dns.is_empty());
        assert!(!f.net.state().table.routes.iter().any(|r| r.iface == iface));
        assert!(f.mgr.journal.load_all().is_empty());
    }

    #[tokio::test]
    async fn follows_what_the_gateway_offers() {
        let f = fixture();
        let follow = Routing { follow: true, ..Routing::default() };
        f.mgr.connect("acme".into(), "Acme".into(), follow, request("pw", None, false)).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert!(s.routes.contains(&"10.97.0.0/16".parse().unwrap()), "{:?}", s.routes);
    }

    #[tokio::test]
    async fn asks_for_the_authenticator_code_and_again_when_it_is_wrong() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), request("code", None, false)).unwrap();
        let s = until(&f.mgr, "acme", |s| matches!(state(s), Some(SessionState::NeedsCode { .. }))).await.unwrap();
        let SessionState::NeedsCode { until: deadline, kind, prompt } = s.state else { unreachable!() };
        assert!(deadline > tunneldeck_core::session::now() + 100);
        assert_eq!(kind, Some(CodeKind::Totp));
        assert_eq!(prompt.as_deref(), Some("Enter the code of your authenticator app"));

        f.mgr.answer("acme", Secret::new("000000")).unwrap();
        let again = |s: Option<&SessionInfo>| {
            matches!(state(s), Some(SessionState::NeedsCode { prompt: Some(p), .. }) if p == "Incorrect code")
        };
        until(&f.mgr, "acme", again).await;
        f.mgr.answer("acme", Secret::new("123456")).unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;

        // twice wrong: the gateway's refusal ends it
        f.mgr.connect("beta".into(), "Beta".into(), Routing::default(), request("code", None, false)).unwrap();
        until(&f.mgr, "beta", |s| matches!(state(s), Some(SessionState::NeedsCode { .. }))).await;
        f.mgr.answer("beta", Secret::new("111111")).unwrap();
        until(&f.mgr, "beta", again).await;
        f.mgr.answer("beta", Secret::new("222222")).unwrap();
        let s = until(&f.mgr, "beta", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        assert_eq!(s.state, SessionState::Failed { reason: "the gateway refused the login: Incorrect code".into() });
        assert!(s.refused);
    }

    #[tokio::test]
    async fn a_code_that_came_with_the_request_is_not_asked_for() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), request("code", Some("123456"), false)).unwrap();
        // nobody answers: it connects with the code it was given
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;

        // one the gateway turns down is asked for on the screen, once
        let stale = request("code", Some("999999"), false);
        f.mgr.connect("beta".into(), "Beta".into(), Routing::default(), stale).unwrap();
        until(&f.mgr, "beta", |s| matches!(state(s), Some(SessionState::NeedsCode { .. }))).await;
        f.mgr.answer("beta", Secret::new("123456")).unwrap();
        until(&f.mgr, "beta", |s| state(s) == Some(&SessionState::Connected)).await;

        let bad = request("code", Some("12 34"), false);
        assert!(matches!(f.mgr.connect("gama".into(), "Gama".into(), routing(), bad), Err(ConnectError::Refused(_))));
    }

    #[tokio::test]
    async fn says_why_a_login_is_refused() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), request("wrong", None, false)).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        let reason = "the gateway refused the login: Login failed - Incorrect username/password";
        assert_eq!(s.state, SessionState::Failed { reason: reason.into() });
        assert!(s.refused);
        assert!(f.net.state().done.is_empty());
        assert!(f.mgr.journal.load_all().is_empty());

        f.mgr.connect("beta".into(), "Beta".into(), routing(), request("unbound", None, false)).unwrap();
        let s = until(&f.mgr, "beta", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        let SessionState::Failed { reason } = &s.state else { unreachable!() };
        assert!(reason.starts_with("no authenticator app is bound"), "{reason}");
        assert!(s.refused);
    }

    #[tokio::test]
    async fn a_certificate_only_the_profile_can_trust() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), request("selfsigned", None, false)).unwrap();
        let s = until(&f.mgr, "acme", |s| state(s).is_some_and(SessionState::is_over)).await.unwrap();
        let SessionState::Failed { reason } = &s.state else { unreachable!() };
        assert!(reason.starts_with("the gateway's certificate is not trusted: if this is the right gateway, put abab"));
        assert!(!s.refused);

        f.mgr.connect("acme".into(), "Acme".into(), routing(), request("selfsigned", None, true)).unwrap();
        until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await;
    }

    #[tokio::test]
    async fn takes_a_running_sonicwall_back() {
        let f = fixture();
        f.mgr.connect("acme".into(), "Acme".into(), routing(), request("pw", None, false)).unwrap();
        let before = until(&f.mgr, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        f.mgr.abandon_all();
        let Launcher::Sim(sim) = &f.mgr.launcher else { unreachable!() };
        let again = Manager::new(f.net.clone(), Launcher::Sim(sim.clone()), f.mgr.layout.clone()).unwrap();
        again.recover().await;
        let s = until(&again, "acme", |s| state(s) == Some(&SessionState::Connected)).await.unwrap();
        assert_eq!((s.iface, s.routes.len(), s.pid), (before.iface, 2, before.pid));
        again.disconnect("acme").unwrap();
        until(&again, "acme", |s| s.is_none()).await;
        assert!(f.net.state().dns.is_empty());
        assert!(again.journal.load_all().is_empty());
    }
}
