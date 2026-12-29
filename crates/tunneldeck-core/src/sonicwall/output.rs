//! What the service's own tunnel process prints, a line at a time, for the
//! service to follow and for the user's log.
//!
//! Each line is a word and, after `: `, what goes with it. Whatever came
//! from the gateway is last on its line and went through
//! [`super::login::text`], so it cannot start a line of its own.

use std::fmt;
use std::net::Ipv4Addr;

use super::login::{CodeKind, text};
use crate::openvpn::push::Pushed;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    /// Logging in.
    Login,
    /// The gateway waits for a code, which comes on the standard input.
    Code { kind: CodeKind, prompt: Option<String> },
    /// The login was turned down, in the gateway's words.
    Refused(String),
    /// No authenticator app is bound to the user yet.
    Unbound,
    /// The certificate is not one the system or the profile trusts; its
    /// digest would make it trusted.
    Untrusted(String),
    /// Logged in: what the gateway offers.
    Offer(Pushed),
    /// The address this end of the link got.
    Address(Ipv4Addr),
    /// The gateway no longer takes the session: only a new login brings it back.
    Expired,
    Error(String),
    /// Something for whoever reads the connection's log: how the gateway
    /// answered, by the names of what it sent. The service does nothing with it.
    Note(String),
    Other,
}

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Line::Login => f.write_str("login"),
            Line::Code { kind, prompt } => {
                let kind = match kind {
                    CodeKind::Totp => "totp",
                    CodeKind::Challenge => "challenge",
                };
                write!(f, "code: {kind} {}", text(prompt.as_deref().unwrap_or("")))
            }
            Line::Refused(said) => write!(f, "refused: {}", text(said)),
            Line::Unbound => f.write_str("unbound"),
            Line::Untrusted(digest) => write!(f, "untrusted: {digest}"),
            Line::Offer(pushed) => {
                write!(f, "offer: {}", serde_json::to_string(pushed).map_err(|_| fmt::Error)?)
            }
            Line::Address(addr) => write!(f, "address: {addr}"),
            Line::Expired => f.write_str("expired"),
            Line::Error(what) => write!(f, "error: {}", text(what)),
            Line::Note(what) => write!(f, "note: {}", text(what)),
            Line::Other => Ok(()),
        }
    }
}

pub fn parse(line: &str) -> Line {
    let line = line.trim_end_matches(['\r', '\n']);
    let (word, rest) = line.split_once(": ").unwrap_or((line, ""));
    match word {
        "login" => Line::Login,
        "code" => {
            let (kind, prompt) = rest.split_once(' ').unwrap_or((rest, ""));
            let kind = match kind {
                "totp" => CodeKind::Totp,
                "challenge" => CodeKind::Challenge,
                _ => return Line::Other,
            };
            Line::Code { kind, prompt: Some(prompt.trim().to_owned()).filter(|p| !p.is_empty()) }
        }
        "refused" => Line::Refused(rest.to_owned()),
        "unbound" => Line::Unbound,
        "untrusted" => crate::forti::config::digest(rest).map_or(Line::Other, Line::Untrusted),
        "offer" => serde_json::from_str(rest).map_or(Line::Other, Line::Offer),
        "address" => rest.parse().map_or(Line::Other, Line::Address),
        "expired" => Line::Expired,
        "error" => Line::Error(rest.to_owned()),
        "note" => Line::Note(rest.to_owned()),
        _ => Line::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_line_reads_back_as_it_was_written() {
        let pushed = Pushed {
            routes: vec!["10.20.0.0/16".parse().unwrap()],
            dns: vec![Ipv4Addr::new(10, 20, 0, 10)],
            domains: vec!["corp.example".into()],
            redirect_gateway: false,
        };
        let lines = [
            Line::Login,
            Line::Code { kind: CodeKind::Totp, prompt: Some("Enter the code".into()) },
            Line::Code { kind: CodeKind::Totp, prompt: None },
            Line::Code { kind: CodeKind::Challenge, prompt: Some("Token: ?".into()) },
            Line::Refused("Login failed - Incorrect username/password".into()),
            Line::Unbound,
            Line::Untrusted("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into()),
            Line::Offer(pushed),
            Line::Address(Ipv4Addr::new(10, 20, 9, 7)),
            Line::Expired,
            Line::Error("no answer from vpn.example.com:4433".into()),
        ];
        for line in lines {
            let written = line.to_string();
            assert!(!written.contains('\n'), "{written:?}");
            assert_eq!(parse(&written), line, "{written:?}");
        }
    }

    #[test]
    fn what_the_gateway_says_stays_on_its_line() {
        let written = Line::Refused("no\r\naddress: 10.0.0.1".into()).to_string();
        assert_eq!(written, "refused: no address: 10.0.0.1");
        assert_eq!(parse(&written), Line::Refused("no address: 10.0.0.1".into()));
    }

    #[test]
    fn anything_else_is_not_a_line() {
        for other in ["", "Using interface ppp0", "untrusted: abc", "address: x", "offer: {", "code: sms 1"] {
            assert_eq!(parse(other), Line::Other, "{other:?}");
        }
    }
}
