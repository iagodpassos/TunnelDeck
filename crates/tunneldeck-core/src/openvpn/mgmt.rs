//! openvpn's management interface, as the service uses it.
//!
//! openvpn runs with `--management <socket> unix --management-hold
//! --management-query-passwords`: it waits for `hold release`, asks for the
//! credentials over the socket instead of reading a file, and reports its
//! state. Lines starting with `>` arrive on their own; the others answer
//! the commands sent, in order.

use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::secret::Secret;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    State(State),
    Password(Password),
    /// Waiting for `hold release`.
    Hold,
    Log { level: LogLevel, text: String },
    Fatal(String),
    Info(String),
    /// A command succeeded.
    Success(String),
    /// A command failed.
    Error(String),
    /// Some other notification (`>BYTECOUNT:`, `>NEED-OK:` and the like).
    Other(String),
    /// Part of a multi-line answer, or anything unexpected.
    Text(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub name: StateName,
    pub detail: String,
    /// The tunnel's own address, once connected.
    pub local: Option<Ipv4Addr>,
    pub remote: Option<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateName {
    Connecting,
    Resolve,
    TcpConnect,
    Wait,
    Auth,
    AuthPending,
    GetConfig,
    AssignIp,
    AddRoutes,
    Connected,
    Reconnecting,
    Exiting,
    Other(String),
}

impl StateName {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Connecting => "CONNECTING",
            Self::Resolve => "RESOLVE",
            Self::TcpConnect => "TCP_CONNECT",
            Self::Wait => "WAIT",
            Self::Auth => "AUTH",
            Self::AuthPending => "AUTH_PENDING",
            Self::GetConfig => "GET_CONFIG",
            Self::AssignIp => "ASSIGN_IP",
            Self::AddRoutes => "ADD_ROUTES",
            Self::Connected => "CONNECTED",
            Self::Reconnecting => "RECONNECTING",
            Self::Exiting => "EXITING",
            Self::Other(s) => s,
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "CONNECTING" => Self::Connecting,
            "RESOLVE" => Self::Resolve,
            "TCP_CONNECT" => Self::TcpConnect,
            "WAIT" => Self::Wait,
            "AUTH" => Self::Auth,
            "AUTH_PENDING" => Self::AuthPending,
            "GET_CONFIG" => Self::GetConfig,
            "ASSIGN_IP" => Self::AssignIp,
            "ADD_ROUTES" => Self::AddRoutes,
            "CONNECTED" => Self::Connected,
            "RECONNECTING" => Self::Reconnecting,
            "EXITING" => Self::Exiting,
            other => Self::Other(other.chars().take(32).collect()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Password {
    /// openvpn wants the credential `kind` ("Auth" is the username and
    /// password; "Private Key" a key's passphrase).
    Need { kind: String, static_challenge: bool },
    /// The server refused it; with `--auth-retry none` openvpn then stops.
    /// `challenge` is a dynamic challenge (`CRV1`) asking for a code.
    Failed { kind: String, challenge: bool },
    /// The server handed out a session token. It is a secret: not kept.
    AuthToken,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Info,
    Warning,
    NonFatal,
    Fatal,
    Debug,
}

pub fn parse(line: &str) -> Line {
    let line = line.strip_suffix('\r').unwrap_or(line);
    if let Some(rest) = line.strip_prefix(">STATE:") {
        return state_fields(rest).map_or_else(|| Line::Other(line.into()), Line::State);
    }
    if let Some(rest) = line.strip_prefix(">PASSWORD:") {
        return Line::Password(password(rest));
    }
    if line.starts_with(">HOLD:") {
        return Line::Hold;
    }
    if let Some(rest) = line.strip_prefix(">LOG:") {
        // time,flags,message
        let mut parts = rest.splitn(3, ',');
        let (_, flags, text) = (parts.next(), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let level = match flags.chars().next() {
            Some('F') => LogLevel::Fatal,
            Some('N') => LogLevel::NonFatal,
            Some('W') => LogLevel::Warning,
            Some('D') => LogLevel::Debug,
            _ => LogLevel::Info,
        };
        return Line::Log { level, text: text.into() };
    }
    if let Some(rest) = line.strip_prefix(">FATAL:") {
        return Line::Fatal(rest.into());
    }
    if let Some(rest) = line.strip_prefix(">INFO:") {
        return Line::Info(rest.into());
    }
    if line.starts_with('>') {
        return Line::Other(line.into());
    }
    if let Some(rest) = line.strip_prefix("SUCCESS:") {
        return Line::Success(rest.trim().into());
    }
    if let Some(rest) = line.strip_prefix("ERROR:") {
        return Line::Error(rest.trim().into());
    }
    Line::Text(line.into())
}

/// `time,NAME,detail,local IPv4,remote,remote port,...`, also the format of
/// the lines the `state` command answers with.
pub fn state_fields(s: &str) -> Option<State> {
    let fields: Vec<&str> = s.split(',').collect();
    let (time, name) = (fields.first()?, fields.get(1)?);
    if time.is_empty() || !time.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(State {
        name: StateName::parse(name),
        detail: fields.get(2).unwrap_or(&"").chars().take(200).collect(),
        local: fields.get(3).and_then(|a| a.parse().ok()),
        remote: fields.get(4).and_then(|a| a.parse().ok()),
    })
}

fn password(rest: &str) -> Password {
    if rest.starts_with("Auth-Token:") {
        return Password::AuthToken;
    }
    let kind = || rest.split('\'').nth(1).unwrap_or("").chars().take(32).collect::<String>();
    if rest.starts_with("Need '") {
        return Password::Need { kind: kind(), static_challenge: rest.contains(" SC:") };
    }
    if rest.starts_with("Verification Failed: '") {
        return Password::Failed { kind: kind(), challenge: rest.contains("CRV1:") };
    }
    Password::Other
}

/// The device openvpn opened, from its log: "Opened utun device utun9" on
/// macOS, "TUN/TAP device tun0 opened" on Linux ("DCO device tun0 opened"
/// when the kernel carries the data). On Linux the configuration may name
/// it: any name an interface can have.
pub fn opened_device(text: &str) -> Option<&str> {
    let text = text.trim_end();
    if let Some(name) = text.strip_prefix("Opened utun device ") {
        let digits = name.strip_prefix("utun")?;
        return (!digits.is_empty() && digits.len() <= 4 && digits.bytes().all(|b| b.is_ascii_digit())).then_some(name);
    }
    let name = text.strip_prefix("TUN/TAP device ").or_else(|| text.strip_prefix("DCO device "))?.strip_suffix(" opened")?;
    let first = name.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric());
    let rest = name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
    (first && rest && name.len() <= 15).then_some(name)
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a credential with a line break or NUL cannot be sent")]
pub struct Unsendable;

/// A value in double quotes, the way openvpn reads it back.
fn quote(out: &mut String, s: &str) -> Result<(), Unsendable> {
    if s.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0)) {
        return Err(Unsendable);
    }
    out.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Ok(())
}

fn credential(command: &str, kind: &str, value: &str) -> Result<Zeroizing<String>, Unsendable> {
    let mut out = Zeroizing::new(String::with_capacity(command.len() + kind.len() + value.len() + 8));
    out.push_str(command);
    out.push(' ');
    quote(&mut out, kind)?;
    out.push(' ');
    quote(&mut out, value)?;
    out.push('\n');
    Ok(out)
}

/// `username "Auth" "..."`
pub fn username(kind: &str, user: &Secret) -> Result<Zeroizing<String>, Unsendable> {
    credential("username", kind, user.expose())
}

/// `password "Auth" "..."`
pub fn password_command(kind: &str, password: &Secret) -> Result<Zeroizing<String>, Unsendable> {
    credential("password", kind, password.expose())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_notifications() {
        assert_eq!(
            parse(">STATE:1700000000,CONNECTED,SUCCESS,10.8.0.6,203.0.113.1,1194,,,"),
            Line::State(State {
                name: StateName::Connected,
                detail: "SUCCESS".into(),
                local: Some(Ipv4Addr::new(10, 8, 0, 6)),
                remote: Some("203.0.113.1".parse().unwrap()),
            })
        );
        let Line::State(s) = parse(">STATE:1700000000,RECONNECTING,ping-restart,,,,,\r") else { panic!() };
        assert_eq!((s.name, s.detail.as_str(), s.local), (StateName::Reconnecting, "ping-restart", None));
        assert_eq!(parse(">HOLD:Waiting for hold release:0"), Line::Hold);
        assert_eq!(
            parse(">LOG:1700000000,W,WARNING: something"),
            Line::Log { level: LogLevel::Warning, text: "WARNING: something".into() }
        );
        assert_eq!(
            parse(">LOG:1700000000,I,PUSH: Received control message: 'PUSH_REPLY,a,b'"),
            Line::Log { level: LogLevel::Info, text: "PUSH: Received control message: 'PUSH_REPLY,a,b'".into() }
        );
        assert_eq!(parse(">FATAL:Cannot open TUN"), Line::Fatal("Cannot open TUN".into()));
        assert_eq!(parse(">INFO:OpenVPN Management Interface"), Line::Info("OpenVPN Management Interface".into()));
        assert_eq!(parse(">BYTECOUNT:1,2"), Line::Other(">BYTECOUNT:1,2".into()));
        assert_eq!(parse("SUCCESS: hold release succeeded"), Line::Success("hold release succeeded".into()));
        assert_eq!(parse("ERROR: unknown command"), Line::Error("unknown command".into()));
        assert_eq!(parse("END"), Line::Text("END".into()));
        assert!(matches!(parse(">STATE:garbage"), Line::Other(_)));
    }

    #[test]
    fn reads_password_requests() {
        let p = |s| match parse(s) {
            Line::Password(p) => p,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            p(">PASSWORD:Need 'Auth' username/password"),
            Password::Need { kind: "Auth".into(), static_challenge: false }
        );
        assert_eq!(
            p(">PASSWORD:Need 'Auth' username/password SC:1,Enter the code"),
            Password::Need { kind: "Auth".into(), static_challenge: true }
        );
        assert_eq!(
            p(">PASSWORD:Need 'Private Key' password"),
            Password::Need { kind: "Private Key".into(), static_challenge: false }
        );
        assert_eq!(
            p(">PASSWORD:Verification Failed: 'Auth'"),
            Password::Failed { kind: "Auth".into(), challenge: false }
        );
        assert_eq!(
            p(">PASSWORD:Verification Failed: 'Auth' ['CRV1:R,E:abc:dXNlcg==:Enter the code']"),
            Password::Failed { kind: "Auth".into(), challenge: true }
        );
        assert_eq!(p(">PASSWORD:Auth-Token:c2VjcmV0"), Password::AuthToken);
    }

    #[test]
    fn sends_credentials_quoted() {
        let cmd = username("Auth", &Secret::new("ana@example.com")).unwrap();
        assert_eq!(cmd.as_str(), "username \"Auth\" \"ana@example.com\"\n");
        let cmd = password_command("Auth", &Secret::new(r#"p"a\ss word"#)).unwrap();
        assert_eq!(cmd.as_str(), "password \"Auth\" \"p\\\"a\\\\ss word\"\n");
        // what openvpn reads back is the password itself
        let words = crate::openvpn::config::tokens(cmd.trim_end()).unwrap();
        assert_eq!(words[2], r#"p"a\ss word"#);
        assert_eq!(password_command("Auth", &Secret::new("a\nsignal SIGTERM")), Err(Unsendable));
    }

    #[test]
    fn finds_the_device_in_the_log() {
        assert_eq!(opened_device("Opened utun device utun9"), Some("utun9"));
        assert_eq!(opened_device("Opened utun device utun"), None);
        assert_eq!(opened_device("Opened utun device ../x"), None);
        assert_eq!(opened_device("TUN/TAP device tun0 opened"), Some("tun0"));
        assert_eq!(opened_device("DCO device tun3 opened\r"), Some("tun3"));
        assert_eq!(opened_device("TUN/TAP device corp_vpn opened"), Some("corp_vpn"));
        for bad in ["TUN/TAP device  opened", "TUN/TAP device ../x opened", "TUN/TAP device a b opened",
                    "TUN/TAP device abcdefghijklmnop opened", "TUN/TAP device tun0 closed", "TUN/TAP device -x opened"] {
            assert_eq!(opened_device(bad), None, "{bad}");
        }
    }
}
