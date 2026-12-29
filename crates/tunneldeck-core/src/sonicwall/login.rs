//! The login, over HTTPS: what is sent and how the answers read.
//!
//! The gateway answers in headers of its own. `X-NE-message` carries what
//! it has to say (an error, or what it asks for) and `X-NE-tf` the second
//! factor it wants: none, a code from an authenticator app, or the answer
//! to a challenge of the RADIUS server behind it.

use crate::cidr::{Ipv4Cidr, prefix_of_mask};
use crate::openvpn::push::{Pushed, push_addr, push_domain};
use crate::secret::Secret;

pub const LOGIN_PATH: &str = "/cgi-bin/userLogin";
pub const CODE_PATH: &str = "/cgi-bin/otpLogin";
pub const SESSION_PATH: &str = "/cgi-bin/sslvpnclient?launchplatform=mac&neProto=3&supportipv6=no";
pub const LOGOUT_PATH: &str = "/cgi-bin/userLogout";
/// What NetExtender calls itself: gateways answer other clients differently.
pub const USER_AGENT: &str = "SonicWALL NetExtender for Linux 10.2.816";
/// Sent with the login, so that the gateway asks for the second factor in
/// headers instead of with a page.
pub const LOGIN_HEADER: (&str, &str) = ("X-NE-SESSIONPROMPT", "true");
pub const CODE_HEADER: (&str, &str) = ("X-NE-pda", "true");
/// The cookie that names the session, and opens the tunnel on gateways that
/// give no `SessionId`.
pub const SESSION_COOKIE: &str = "swap";

/// What the gateway says is shown to the user: a line of it, no more.
const MAX_MESSAGE: usize = 200;
const MAX_ROUTES: usize = 1024;
const MAX_KEYS: usize = 256;

fn form(pairs: &[(&str, &str)]) -> Secret {
    let mut out = String::new();
    for (name, value) in pairs {
        if !out.is_empty() {
            out.push('&');
        }
        out.push_str(name);
        out.push('=');
        for b in value.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    Secret::new(out)
}

/// The body of the first request.
pub fn login_form(username: &str, password: &str, domain: &str) -> Secret {
    form(&[("username", username), ("password", password), ("domain", domain), ("login", "true")])
}

/// The code of an authenticator app, to [`CODE_PATH`].
pub fn code_form(code: &str) -> Secret {
    form(&[("password", code)])
}

/// The answer to a challenge, to [`LOGIN_PATH`] again with what the gateway
/// gave to tell the logins apart.
pub fn challenge_form(username: &str, password: &str, domain: &str, state: &str, answer: &str) -> Secret {
    form(&[
        ("username", username),
        ("password", password),
        ("domain", domain),
        ("login", "true"),
        ("pstate", state),
        ("state", "RADIUSCHALLENGE"),
        ("radiusReply", answer),
    ])
}

/// What kind of code the gateway waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeKind {
    /// Six digits from an authenticator app.
    Totp,
    /// Whatever the server behind the gateway asks: its message says.
    Challenge,
}

/// Where a login stands after an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Logged in.
    In,
    Code { kind: CodeKind, prompt: Option<String>, state: Option<String> },
    /// Turned down, in the gateway's words.
    Refused(String),
    /// The user has no authenticator app bound yet: that is done once, in
    /// the gateway's portal.
    Unbound,
    /// A second factor TunnelDeck does not know.
    Unsupported(String),
}

/// A line of text from the gateway, fit to show: nothing that is not
/// printable, and not long.
pub fn text(s: &str) -> String {
    let clean: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let clean = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    clean.chars().take(MAX_MESSAGE).collect()
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim())
}

/// Reads the headers of an answer to a login or to a code.
pub fn step(headers: &[(String, String)]) -> Step {
    let message = header(headers, "X-NE-message").map(text).filter(|m| !m.is_empty());
    let factor = header(headers, "X-NE-tf").unwrap_or("0");
    let unbound = message.as_deref().is_some_and(|m| {
        let m = m.to_ascii_lowercase();
        m.contains("bind your app") || m.contains("bind it")
    });
    if unbound {
        return Step::Unbound;
    }
    match factor {
        "" | "0" => message.map_or(Step::In, Step::Refused),
        "1" => Step::Code { kind: CodeKind::Totp, prompt: message, state: None },
        "5" => {
            let state = header(headers, "X-NE-rsastate").map(str::to_owned).filter(|s| !s.is_empty());
            Step::Code { kind: CodeKind::Challenge, prompt: message, state }
        }
        other => Step::Unsupported(text(other)),
    }
}

/// What the gateway offers once logged in, and what opens the tunnel.
#[derive(Clone, Debug, Default)]
pub struct Session {
    pub pushed: Pushed,
    /// `SessionId`, which opens the tunnel in its second version.
    pub id: Option<Secret>,
    /// `NX_TUNNEL_PROTO_VER`; the first version has none.
    pub version: Option<String>,
    /// The names of everything it said, for a diagnosis: never the values.
    pub keys: Vec<String>,
}

/// `10.0.0.0/255.255.0.0` or `10.0.0.0/16`.
fn route(value: &str) -> Option<Ipv4Cidr> {
    let (dest, size) = value.split_once('/')?;
    let prefix = match size.trim().parse::<u8>() {
        Ok(p) => p,
        Err(_) => prefix_of_mask(size.trim().parse().ok()?)?,
    };
    Ipv4Cidr::containing(dest.trim().parse().ok()?, prefix).ok()
}

/// What follows ` = `, without the quotes and the `;` of the script the
/// values come from.
fn bare(value: &str) -> &str {
    value.trim().trim_end_matches(';').trim().trim_matches(['"', '\''])
}

/// Names the gateway sent (of headers, of what it offers), for the log:
/// only the ones that look like names, a few of them, and never a value.
pub fn names<'a>(all: impl IntoIterator<Item = &'a str>) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_".contains(&b);
    let named = |n: &&str| !n.is_empty() && n.len() <= 40 && n.bytes().all(plain);
    let mut out: Vec<String> = all.into_iter().filter(named).map(str::to_ascii_lowercase).collect();
    out.sort();
    out.dedup();
    out.truncate(40);
    if out.is_empty() { "none".into() } else { out.join(", ") }
}

/// Reads the answer to [`SESSION_PATH`]: lines of `key = value` among the
/// markup of a page.
pub fn session(body: &str) -> Session {
    let mut out = Session::default();
    for line in body.lines() {
        let line = line.trim();
        if line.starts_with('<') || line.starts_with("}<") {
            continue;
        }
        let Some((key, value)) = line.split_once(" = ") else { continue };
        let (key, value) = (key.trim(), bare(value));
        let named = !key.is_empty() && key.len() <= 64 && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !named {
            continue;
        }
        if out.keys.len() < MAX_KEYS && !out.keys.iter().any(|k| k == key) {
            out.keys.push(key.to_owned());
        }
        match key {
            "Route" => match route(value) {
                Some(cidr) if cidr.is_default() => out.pushed.redirect_gateway = true,
                Some(cidr) if out.pushed.routes.len() < MAX_ROUTES && !out.pushed.routes.contains(&cidr) => {
                    out.pushed.routes.push(cidr);
                }
                _ => {}
            },
            "dns1" | "dns2" | "dnsServer" | "dnsServer2" if value != "0.0.0.0" => push_addr(&mut out.pushed.dns, value),
            "dnsSuffix" | "dnsSuffixes" | "pppDnsSuffix" => {
                for d in value.split([';', ',', ' ']) {
                    push_domain(&mut out.pushed.domains, d.trim());
                }
            }
            "TunnelAllMode" | "tunnelAll" if value == "1" || value.eq_ignore_ascii_case("true") => {
                out.pushed.redirect_gateway = true;
            }
            "SessionId" if out.id.is_none() && !value.is_empty() => out.id = Some(Secret::new(value)),
            "NX_TUNNEL_PROTO_VER" if out.version.is_none() => out.version = Some(text(value)),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect()
    }

    #[test]
    fn forms_escape_everything_that_is_not_plain() {
        let body = login_form("ana.souza", "p&ss=w rd+%é", "Head Office");
        assert_eq!(
            body.expose(),
            "username=ana.souza&password=p%26ss%3Dw%20rd%2B%25%C3%A9&domain=Head%20Office&login=true"
        );
        assert_eq!(code_form("123456").expose(), "password=123456");
        let again = challenge_form("ana", "pw", "D", "abc/1=", "42");
        assert!(again.expose().ends_with("&pstate=abc%2F1%3D&state=RADIUSCHALLENGE&radiusReply=42"));
    }

    #[test]
    fn reads_where_a_login_stands() {
        assert_eq!(step(&headers(&[("Server", "SonicWALL SSLVPN Web Server")])), Step::In);
        assert_eq!(step(&headers(&[("X-NE-tf", "0")])), Step::In);
        assert_eq!(
            step(&headers(&[("X-NE-Message", "Login failed - Incorrect username/password")])),
            Step::Refused("Login failed - Incorrect username/password".into())
        );
        assert_eq!(
            step(&headers(&[("x-ne-tf", "1"), ("x-ne-message", "Please enter the code")])),
            Step::Code { kind: CodeKind::Totp, prompt: Some("Please enter the code".into()), state: None }
        );
        assert_eq!(
            step(&headers(&[("X-NE-tf", "5"), ("X-NE-rsastate", "s1"), ("X-NE-message", "Token:")])),
            Step::Code { kind: CodeKind::Challenge, prompt: Some("Token:".into()), state: Some("s1".into()) }
        );
        assert_eq!(step(&headers(&[("X-NE-tf", "4")])), Step::Unsupported("4".into()));
        let unbound = "You need to bind your App for Time based One-Time password. \
                       Please go to the portal to login and bind it.";
        assert_eq!(step(&headers(&[("X-NE-message", unbound), ("X-NE-tf", "1")])), Step::Unbound);
    }

    #[test]
    fn what_the_gateway_says_is_one_short_line() {
        assert_eq!(text("  Enter\r\nthe\tcode\u{7}  "), "Enter the code");
        assert_eq!(text(&"x".repeat(500)).len(), 200);
        let s = step(&headers(&[("X-NE-message", "bad\r\nrefused: no")]));
        assert_eq!(s, Step::Refused("bad refused: no".into()));
    }

    const PAGE: &str = "<html><head><script>\n\
        function neLauncherInit(){\n\
        NX_TUNNEL_PROTO_VER = 2.0\n\
        SessionId = \"c2Vzc2lvbi1pZA==\";\n\
        Route = 10.20.0.0/255.255.0.0\n\
        Route = 192.168.50.0/24\n\
        Route = 10.20.0.0/255.255.0.0\n\
        Route = 300.1.1.1/8\n\
        dns1 = 10.20.0.10\n\
        dns2 = 0.0.0.0\n\
        dnsSuffix = corp.example;lab.example\n\
        ipv6Support = no\n\
        weird key = 1\n\
        }</script></head></html>\n";

    #[test]
    fn reads_what_the_gateway_offers() {
        let s = session(PAGE);
        assert_eq!(s.version.as_deref(), Some("2.0"));
        assert_eq!(s.id.as_ref().map(Secret::expose), Some("c2Vzc2lvbi1pZA=="));
        let routes: Vec<String> = s.pushed.routes.iter().map(ToString::to_string).collect();
        assert_eq!(routes, ["10.20.0.0/16", "192.168.50.0/24"]);
        assert_eq!(s.pushed.dns, ["10.20.0.10".parse::<std::net::Ipv4Addr>().unwrap()]);
        assert_eq!(s.pushed.domains, ["corp.example", "lab.example"]);
        assert!(!s.pushed.redirect_gateway);
        assert_eq!(
            s.keys,
            ["NX_TUNNEL_PROTO_VER", "SessionId", "Route", "dns1", "dns2", "dnsSuffix", "ipv6Support"]
        );
    }

    #[test]
    fn everything_through_the_tunnel() {
        assert!(session("Route = 0.0.0.0/0.0.0.0\n").pushed.redirect_gateway);
        assert!(session("TunnelAllMode = 1\n").pushed.redirect_gateway);
        let s = session("TunnelAllMode = 0\nRoute = 10.0.0.0/8\n");
        assert!(!s.pushed.redirect_gateway);
        assert!(session("").id.is_none());
    }
}
