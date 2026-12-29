//! `tunneldeckd nx-tunnel`: one SonicWall SSL VPN tunnel, as a process of
//! its own, so that it outlives a restart of the service as the other
//! stacks' programs do.
//!
//! The service starts it and talks to it as it talks to openconnect. On
//! the standard input come, a line each: where to connect (JSON), the
//! password, and later every code it asks for. What it does it prints, in
//! the lines of [`tunneldeck_core::sonicwall::output`]. It sets no route
//! and no DNS server: `pppd` makes the interface and the service does the
//! rest.

mod link;
pub(crate) mod web;

use std::io::{self, BufRead, Write};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use tunneldeck_core::sonicwall::frame::connect_request;
use tunneldeck_core::sonicwall::login::{self, CodeKind, Session, Step};
use tunneldeck_core::sonicwall::output::Line;
use tunneldeck_core::sonicwall::{self, Gateway};
use zeroize::Zeroizing;

pub use link::{keep as pppd_main, pppd};
use web::Web;

/// How many codes are asked for before giving up: a gateway locks the user
/// out after a few wrong ones.
const MAX_CODES: usize = 3;

/// The first line of the standard input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Start {
    pub gateway: Gateway,
    pub username: String,
}

/// Set by a signal once the tunnel is carried: the loop then ends it.
static STOP: AtomicBool = AtomicBool::new(false);
/// Until then a signal ends the process where it stands: nothing is up.
static CARRYING: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    if CARRYING.load(Ordering::Relaxed) {
        STOP.store(true, Ordering::Relaxed);
    } else {
        // SAFETY: async-signal-safe, and nothing of this process needs undoing.
        unsafe { libc::_exit(0) };
    }
}

fn signals() {
    // SAFETY: a handler that only touches atomics or exits; no SA_RESTART, so
    // that the loop's wait is interrupted.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as usize;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }
}

fn say(line: &Line) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

/// A line of the standard input, without its end; `None` when it closed.
fn read_line(input: &mut dyn BufRead) -> Option<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    match input.read_line(&mut line) {
        Ok(n) if n > 0 => {
            while line.ends_with(['\n', '\r']) {
                line.pop();
            }
            Some(line)
        }
        _ => None,
    }
}

/// How the gateway answered, for the log: the status, which second factor
/// it wants and the names of its headers. Never what a header holds.
fn answered(what: &str, answer: &web::Answer) -> Line {
    let header = |name: &str| answer.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim());
    let factor = header("X-NE-tf").filter(|v| !v.is_empty() && v.len() <= 3 && v.bytes().all(|b| b.is_ascii_digit()));
    let headers = login::names(answer.headers.iter().map(|(n, _)| n.as_str()));
    Line::Note(format!(
        "{what} answered {}; second factor: {}; headers: {headers}",
        answer.status,
        factor.unwrap_or("not said")
    ))
}

/// Logs in. `ask` shows what the gateway waits for and returns the code;
/// what goes wrong is the line to print.
fn log_in(
    web: &mut Web<'_>,
    start: &Start,
    password: &str,
    ask: &mut dyn FnMut(&Line) -> Option<Zeroizing<String>>,
) -> Result<(), Line> {
    let failed = |e: io::Error| Line::Error(format!("no answer from {}: {e}", start.gateway.authority()));
    let (user, domain) = (start.username.as_str(), start.gateway.domain.as_str());
    let first = login::login_form(user, password, domain);
    let mut answer = web.post(login::LOGIN_PATH, &first, &[login::LOGIN_HEADER]).map_err(failed)?;
    let mut asked = 0;
    // what the gateway said of the last code, shown with the next request
    let mut said: Option<String> = None;
    loop {
        say(&answered("the login", &answer));
        if answer.status != 200 {
            return Err(Line::Error(format!("the gateway answered the login with status {}", answer.status)));
        }
        match login::step(&answer.headers) {
            Step::In => return Ok(()),
            Step::Unbound => return Err(Line::Unbound),
            Step::Unsupported(n) => {
                return Err(Line::Error(format!("the gateway asks for a second factor TunnelDeck does not know ({n})")));
            }
            // a code turned down: the login starts over, and asks again
            Step::Refused(why) if asked > 0 && asked < MAX_CODES && said.is_none() => {
                said = Some(why);
                answer = web.post(login::LOGIN_PATH, &first, &[login::LOGIN_HEADER]).map_err(failed)?;
            }
            Step::Refused(why) => return Err(Line::Refused(why)),
            Step::Code { kind, prompt, state } => {
                asked += 1;
                let code = ask(&Line::Code { kind, prompt: said.take().or(prompt) })
                    .ok_or_else(|| Line::Error("no code came".into()))?;
                answer = match kind {
                    CodeKind::Totp => web.post(login::CODE_PATH, &login::code_form(&code), &[login::CODE_HEADER]),
                    CodeKind::Challenge => {
                        let body = login::challenge_form(user, password, domain, state.as_deref().unwrap_or(""), &code);
                        web.post(login::LOGIN_PATH, &body, &[login::LOGIN_HEADER])
                    }
                }
                .map_err(failed)?;
            }
        }
    }
}

/// What the gateway offers, and what opens the tunnel.
fn session(web: &mut Web<'_>, start: &Start) -> Result<(Session, Zeroizing<String>), Line> {
    let answer = web
        .get(login::SESSION_PATH)
        .map_err(|e| Line::Error(format!("no answer from {}: {e}", start.gateway.authority())))?;
    if let Step::Refused(why) = login::step(&answer.headers) {
        return Err(Line::Refused(why));
    }
    let session = login::session(&answer.body);
    // a gateway that names no tunnel version opens it by the cookie of the
    // login, even when it sends a SessionId too; one that names it, by that
    let (id, cookie) = (session.id.as_ref().map(|id| id.expose().to_owned()), web.cookie(login::SESSION_COOKIE));
    let by_cookie = cookie.is_some() && (session.version.is_none() || id.is_none());
    let key = if by_cookie { cookie.map(str::to_owned) } else { id };
    say(&Line::Note(format!(
        "the session page answered {}; it offers: {}",
        answer.status,
        login::names(session.keys.iter().map(String::as_str))
    )));
    say(&Line::Note(format!(
        "tunnel version: {}; opened by: {}",
        session.version.as_deref().map_or("not said".into(), login::text),
        match (&key, by_cookie) {
            (Some(_), true) => "the session cookie",
            (Some(_), false) => "SessionId",
            (None, _) => "nothing",
        }
    )));
    match key {
        Some(key) if answer.status == 200 && !session.keys.is_empty() => Ok((session, Zeroizing::new(key))),
        _ => Err(Line::Error("the gateway logged in but gave no tunnel: is the SSL VPN allowed for this user?".into())),
    }
}

/// Everything up to the open tunnel.
fn prepare(
    web: &mut Web<'_>,
    start: &Start,
    password: &str,
    ask: &mut dyn FnMut(&Line) -> Option<Zeroizing<String>>,
) -> Result<(Session, Zeroizing<String>), Line> {
    log_in(web, start, password, ask)?;
    session(web, start)
}

fn run(input: &mut dyn BufRead) -> Result<(), Line> {
    let invalid = |e: &dyn std::fmt::Display| Line::Error(format!("not what the service sends: {e}"));
    let first = read_line(input).ok_or_else(|| invalid(&"nothing came"))?;
    let start: Start = serde_json::from_str(&first).map_err(|e| invalid(&e))?;
    start.gateway.validate().map_err(|e| invalid(&e))?;
    sonicwall::username(&start.username).map_err(|e| invalid(&e))?;
    let password = read_line(input).ok_or_else(|| invalid(&"no password came"))?;
    sonicwall::password(&password).map_err(|e| invalid(&e))?;
    pppd().map_err(Line::Error)?;
    let program = std::env::current_exe().map_err(|e| Line::Error(format!("cannot find this program: {e}")))?;

    let gateway = &start.gateway;
    let tls = crate::tls::Tls::new(&gateway.host, gateway.port, &gateway.trusted_certs).map_err(Line::Error)?;
    // first of all, whether this is a gateway to give a password to
    if let Err(e) = tls.connect() {
        return Err(match tls.untrusted(&e) {
            Some(digest) => Line::Untrusted(digest),
            None => Line::Error(format!("cannot reach {}: {e}", start.gateway.authority())),
        });
    }
    say(&Line::Login);
    let mut web = Web::new(&tls, start.gateway.authority());
    let mut ask = |line: &Line| {
        say(line);
        read_line(input)
    };
    let (session, key) = prepare(&mut web, &start, &password, &mut ask)?;
    drop(password);
    say(&Line::Offer(session.pushed.clone()));

    let request = connect_request(&key).map_err(|e| Line::Error(e.to_string()))?;
    let cannot = |e: io::Error| Line::Error(format!("cannot open the tunnel: {e}"));
    let (mut conn, mut sock) = tls.connect().map_err(cannot)?;
    conn.writer().write_all(&request).map_err(cannot)?;
    while conn.wants_write() {
        conn.write_tls(&mut sock).map_err(cannot)?;
    }
    let mut wire = link::TlsWire::new(conn, sock).map_err(cannot)?;
    let ppp = link::Ppp::start(&program).map_err(|e| Line::Error(format!("cannot start pppd: {e}")))?;

    CARRYING.store(true, Ordering::Relaxed);
    let mut last: Option<Ipv4Addr> = None;
    let mut address = |addr: Ipv4Addr| {
        if last != Some(addr) {
            last = Some(addr);
            say(&Line::Address(addr));
        }
    };
    let mut carried = link::Carried::default();
    let began = std::time::Instant::now();
    let end = {
        use std::os::fd::AsRawFd;
        link::pump(&mut wire, ppp.terminal.as_raw_fd(), &STOP, &mut address, &mut carried)
    };
    say(&Line::Note(format!("the tunnel ended after {} s: {carried}", began.elapsed().as_secs())));
    ppp.stop();
    drop(wire);
    // the gateway counts the sessions of a user: this one is given back
    let _ = web.get(login::LOGOUT_PATH);
    match end {
        link::End::Stopped => Ok(()),
        link::End::Closed => Err(Line::Error("the gateway closed the tunnel".into())),
        link::End::Refused(said) => Err(Line::Error(format!("the gateway did not open the tunnel: {said}"))),
        link::End::Hangup => Err(Line::Error("pppd ended: the link did not come up, or dropped".into())),
        link::End::Failed(why) => Err(Line::Error(format!("the tunnel failed: {why}"))),
    }
}

/// `false` when it ended for any reason but being asked to.
pub fn main() -> bool {
    signals();
    match run(&mut io::stdin().lock()) {
        Ok(()) => true,
        Err(line) => {
            say(&line);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::web::tests::{Local, answer, gateway};
    use super::*;

    const PAGE: &str =
        "<html>\nNX_TUNNEL_PROTO_VER = 2.0\nSessionId = c2Vzc2lvbg==\nRoute = 10.20.0.0/255.255.0.0\n</html>\n";

    fn start() -> Start {
        let (host, domain) = ("vpn.example.com".into(), "LocalDomain".into());
        let gateway = Gateway { host, port: 4433, domain, trusted_certs: vec![] };
        Start { gateway, username: "ana".into() }
    }

    type Ready = Result<(Session, Zeroizing<String>), Line>;

    /// Runs the login against a scripted gateway, answering codes from `codes`.
    fn attempt(script: Vec<String>, codes: &[&str]) -> (Ready, Vec<Line>, Vec<String>) {
        let (port, requests) = gateway(script);
        let mut codes = codes.iter();
        let mut asked = Vec::new();
        let mut ask = |line: &Line| {
            asked.push(line.clone());
            codes.next().map(|c| Zeroizing::new((*c).to_owned()))
        };
        let dial = Local(port);
        let mut web = Web::new(&dial, start().gateway.authority());
        let result = prepare(&mut web, &start(), "s3cret&1", &mut ask);
        (result, asked, requests.try_iter().collect())
    }

    #[test]
    fn notes_name_what_the_gateway_sent_and_never_what_it_holds() {
        let answer = web::Answer {
            status: 200,
            headers: vec![
                ("Set-Cookie".into(), "swap=s3cr3t".into()),
                ("X-NE-tf".into(), " 1 ".into()),
                ("X-NE-rsastate".into(), "st4te".into()),
                ("bad name\u{7}".into(), "x".into()),
            ],
            body: String::new(),
        };
        let said = answered("the login", &answer).to_string();
        assert_eq!(said, "note: the login answered 200; second factor: 1; headers: set-cookie, x-ne-rsastate, x-ne-tf");
        let odd = web::Answer { status: 302, headers: vec![("X-NE-tf".into(), "1; drop".into())], body: String::new() };
        assert_eq!(
            answered("the login", &odd).to_string(),
            "note: the login answered 302; second factor: not said; headers: x-ne-tf"
        );
    }

    #[test]
    fn logs_in_with_a_password_alone() {
        let script = vec![answer("Set-Cookie: swap=abc; path=/\r\n", ""), answer("", PAGE)];
        let (result, asked, sent) = attempt(script, &[]);
        let (session, key) = result.unwrap();
        assert_eq!(key.as_str(), "c2Vzc2lvbg==");
        assert_eq!(session.pushed.routes.len(), 1);
        assert!(asked.is_empty());
        assert!(sent[0].ends_with("username=ana&password=s3cret%261&domain=LocalDomain&login=true"), "{}", sent[0]);
        assert!(sent[1].starts_with("GET /cgi-bin/sslvpnclient?launchplatform=mac"));
        assert!(sent[1].contains("\r\nCookie: swap=abc\r\n"));
    }

    #[test]
    fn the_cookie_opens_a_tunnel_of_no_named_version() {
        let page = "SessionId = c2Vzc2lvbg==\nRoute = 10.20.0.0/255.255.0.0\n";
        let (result, ..) = attempt(vec![answer("Set-Cookie: swap=abc; path=/\r\n", ""), answer("", page)], &[]);
        assert_eq!(result.unwrap().1.as_str(), "abc");
    }

    #[test]
    fn asks_for_the_authenticator_code() {
        let script = vec![
            answer("Set-Cookie: swap=abc\r\nX-NE-tf: 1\r\nX-NE-message: Enter the code\r\n", ""),
            answer("X-NE-tf: 0\r\n", ""),
            answer("", "Route = 10.0.0.0/8\n"),
        ];
        let (result, asked, sent) = attempt(script, &["123456"]);
        // no SessionId: the cookie opens the tunnel
        assert_eq!(result.unwrap().1.as_str(), "abc");
        assert_eq!(asked, [Line::Code { kind: CodeKind::Totp, prompt: Some("Enter the code".into()) }]);
        assert!(sent[1].starts_with("POST /cgi-bin/otpLogin HTTP/1.0\r\n"));
        assert!(sent[1].contains("\r\nX-NE-pda: true\r\n"));
        assert!(sent[1].ends_with("\r\n\r\npassword=123456"));
    }

    #[test]
    fn a_wrong_code_is_asked_for_again_in_the_gateways_words() {
        let wants = "X-NE-tf: 1\r\n";
        let script = vec![
            answer(wants, ""),
            answer("X-NE-message: Incorrect code\r\n", ""),
            answer(wants, ""),
            answer("", ""),
            answer("", PAGE),
        ];
        let (result, asked, sent) = attempt(script, &["000000", "123456"]);
        assert!(result.is_ok());
        assert_eq!(
            asked,
            [
                Line::Code { kind: CodeKind::Totp, prompt: None },
                Line::Code { kind: CodeKind::Totp, prompt: Some("Incorrect code".into()) },
            ]
        );
        assert!(sent[2].starts_with("POST /cgi-bin/userLogin"));
        assert!(sent[3].ends_with("password=123456"));
    }

    #[test]
    fn answers_a_challenge_with_the_login_again() {
        let script = vec![
            answer("X-NE-tf: 5\r\nX-NE-rsastate: st/1\r\nX-NE-message: Token:\r\n", ""),
            answer("", ""),
            answer("", PAGE),
        ];
        let (result, asked, sent) = attempt(script, &["998877"]);
        assert!(result.is_ok());
        assert_eq!(asked, [Line::Code { kind: CodeKind::Challenge, prompt: Some("Token:".into()) }]);
        assert!(sent[1].ends_with("&login=true&pstate=st%2F1&state=RADIUSCHALLENGE&radiusReply=998877"), "{}", sent[1]);
    }

    #[test]
    fn says_why_a_login_did_not_go_through() {
        let refused = answer("X-NE-message: Login failed - Incorrect username/password\r\n", "");
        let (result, ..) = attempt(vec![refused], &[]);
        assert_eq!(result.unwrap_err(), Line::Refused("Login failed - Incorrect username/password".into()));

        let says = "You need to bind your App for Time based One-Time password.";
        let unbound = answer(&format!("X-NE-tf: 1\r\nX-NE-message: {says}\r\n"), "");
        assert_eq!(attempt(vec![unbound], &[]).0.unwrap_err(), Line::Unbound);

        let (result, ..) = attempt(vec![answer("X-NE-tf: 4\r\n", "")], &[]);
        assert!(matches!(result.unwrap_err(), Line::Error(e) if e.contains("second factor")));

        // the user gave no code: the service closed the input
        let (result, ..) = attempt(vec![answer("X-NE-tf: 1\r\n", "")], &[]);
        assert_eq!(result.unwrap_err(), Line::Error("no code came".into()));

        // logged in, but the page offers nothing
        let (result, ..) = attempt(vec![answer("Set-Cookie: swap=abc\r\n", ""), answer("", "<html></html>")], &[]);
        assert!(matches!(result.unwrap_err(), Line::Error(e) if e.contains("gave no tunnel")));

        let moved = "HTTP/1.0 302 Found\r\nLocation: https://elsewhere.example/\r\n\r\n".to_owned();
        assert!(matches!(attempt(vec![moved], &[]).0.unwrap_err(), Line::Error(e) if e.contains("302")));
    }

    #[test]
    fn stops_asking_after_a_few_wrong_codes() {
        let wants = || answer("X-NE-tf: 1\r\n", "");
        let wrong = || answer("X-NE-message: Incorrect code\r\n", "");
        let script = vec![wants(), wrong(), wants(), wrong(), wants(), wrong()];
        let (result, asked, _) = attempt(script, &["1", "2", "3", "4"]);
        assert_eq!(result.unwrap_err(), Line::Refused("Incorrect code".into()));
        assert_eq!(asked.len(), 3);
    }

    #[test]
    fn the_first_line_is_checked() {
        let bad_host = r#"{"gateway":{"host":"a b","port":1,"domain":"d"},"username":"u"}"#;
        for first in [String::new(), "{}\n".into(), format!("{bad_host}\npw\n")] {
            let mut input = io::Cursor::new(first.as_bytes());
            let result = run(&mut input);
            assert!(matches!(result, Err(Line::Error(e)) if e.starts_with("not what the service sends")), "{first:?}");
        }
    }
}
