//! The protocol between the clients and the root service.
//!
//! A frame is a 4-byte big-endian length followed by that much JSON. See
//! `docs/ipc.md` for the messages.

use std::io::{self, Read, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::apply::Routing;
use crate::forti::config::Gateway;
use crate::history::{Mark, Record};
use crate::secret::Secret;
use crate::session::SessionInfo;

/// 2: connections (`connect`, `disconnect`, `sessions`).
/// 3: FortiGate SSL, and one-time codes (`answer`).
/// 4: IPsec (IKEv1, pre-shared key and XAuth).
/// 5: Cisco Secure Access through openconnect, and the `expired` state.
/// 6: `clean`, for what dead sessions left behind.
/// 7: `watch`, to hear of changes as they happen.
/// 8: IPsec over IKEv2 too (`ike_version`), with EAP-MSCHAPv2.
/// 9: the history of the connections (`history`, `history_settings`,
///    `history_clear`).
/// 10: connections that follow what the server offers, all traffic included.
/// 11: SonicWall SSL VPN, and what kind of code a connection waits for.
pub const PROTOCOL_VERSION: u32 = 11;
pub const MAX_FRAME: usize = 1 << 20;

/// The service's configuration, which the installer writes as root: who may
/// talk to it, and the programs it runs. Readable by all; nothing secret.
#[cfg(target_os = "macos")]
pub const SERVICE_CONFIG: &str = "/Library/Application Support/TunnelDeck/service.json";
#[cfg(not(target_os = "macos"))]
pub const SERVICE_CONFIG: &str = "/etc/tunneldeck/service.json";

/// Where the installed service listens. Its directory belongs to root.
#[cfg(target_os = "macos")]
pub const SOCKET: &str = "/var/run/tunneldeck/tunneldeckd.sock";
#[cfg(not(target_os = "macos"))]
pub const SOCKET: &str = "/run/tunneldeck/tunneldeckd.sock";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
// one at a time, never kept in bulk: the size does not matter
#[expect(clippy::large_enum_variant)]
pub enum Request {
    /// The only request answered before the client is authenticated, so that
    /// an app newer than the installed service can say so.
    Hello { protocol: u32, client: String },
    Status {},
    /// Connects a profile. The answer comes at once; how it goes is in
    /// `sessions`.
    Connect {
        profile: String,
        name: String,
        routing: Routing,
        stack: StackRequest,
    },
    Disconnect {
        profile: String,
    },
    Sessions {},
    /// The one-time code a connection in `needs_code` waits for.
    Answer {
        profile: String,
        code: Secret,
    },
    /// Removes what TunnelDeck's own sessions left behind once over. The
    /// service finds it itself: nothing named by the client is removed.
    Clean {},
    /// Answered once the count of changes to the sessions is not `since`
    /// (at once, if it is not already), or after a while without any: the
    /// client then reads the sessions again, and watches from the new count.
    Watch { since: u64 },
    /// The connections that were up, or tried, at some point of `from..=to`
    /// (seconds since the epoch), as the service wrote them down.
    History { from: u64, to: u64 },
    /// Whether the connections are written down and for how long they are
    /// kept; what is given changes, and the answer is how it stands.
    HistorySettings {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keep_months: Option<u32>,
    },
    /// Erases the history. What lasts is written down again from here on.
    HistoryClear {},
}

/// What a stack needs to connect, from the client: the service reads no
/// file and runs no command on a client's behalf.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum StackRequest {
    OpenVpn {
        /// The `.ovpn` as the user has it; the service checks and rewrites
        /// it. A secret: it usually carries the private key.
        config: Secret,
        #[serde(default)]
        username: Option<Secret>,
        #[serde(default)]
        password: Option<Secret>,
    },
    /// A FortiGate, through openconnect: the service makes its command line
    /// from these.
    Forti {
        gateway: Gateway,
        username: Secret,
        password: Secret,
    },
    /// IKEv1 or IKEv2 through the service's own charon, which gets the connection
    /// and the secrets over VICI.
    Ipsec {
        gateway: crate::ipsec::config::Gateway,
        username: Secret,
        password: Secret,
        psk: Secret,
    },
    /// openconnect, with the session a SAML login got: the service runs no
    /// login itself.
    Cisco {
        gateway: crate::openconnect::Gateway,
        cookie: Secret,
    },
    /// SonicWall's SSL VPN, which the service speaks itself. `code` is the
    /// authenticator's, when the client already has it; without it, or if
    /// the gateway turns it down, the connection asks (`needs_code`).
    SonicWall {
        gateway: crate::sonicwall::Gateway,
        username: Secret,
        password: Secret,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<Secret>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestFrame {
    pub id: u64,
    pub request: Request,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Response {
    Hello {
        protocol: u32,
        version: String,
        /// Whether this client may send anything besides `hello`.
        authorized: bool,
    },
    Status {
        version: String,
        pid: u32,
        uptime_secs: u64,
        /// Running unprivileged, for development.
        dev: bool,
    },
    /// A `connect` or `disconnect` is under way.
    Accepted {},
    Sessions {
        sessions: Vec<SessionInfo>,
    },
    /// What `clean` removed, for people; empty when there was nothing.
    Cleaned {
        removed: Vec<String>,
    },
    /// To `watch`: the count of changes now.
    Changed {
        changes: u64,
    },
    History {
        /// Oldest first.
        records: Vec<Record>,
        marks: Vec<Mark>,
        /// There were more than fit in an answer: the oldest were left out.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        truncated: bool,
    },
    HistorySettings {
        enabled: bool,
        keep_months: u32,
    },
    Error { code: ErrorCode, message: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseFrame {
    pub id: u64,
    pub response: Response,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    ProtocolMismatch,
    Unauthorized,
    /// The profile is already connected, or busy disconnecting.
    Busy,
    /// Nothing to disconnect.
    NotFound,
    /// The request is fine, but connecting it would break something (its
    /// configuration or routes).
    Refused,
    /// Something the service needs is missing or no longer trusted.
    Unavailable,
}

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("frame of {0} bytes (the limit is {MAX_FRAME})")]
    Size(usize),
    // without serde_json's message, which can quote the input
    #[error("malformed message")]
    Json,
}

pub fn encode<T: Serialize>(msg: &T) -> Result<Vec<u8>, FrameError> {
    let mut buf = vec![0; 4];
    serde_json::to_writer(&mut buf, msg).map_err(|_| FrameError::Json)?;
    let len = buf.len() - 4;
    if len > MAX_FRAME {
        return Err(FrameError::Size(len));
    }
    buf[..4].copy_from_slice(&(len as u32).to_be_bytes());
    Ok(buf)
}

/// Checks a frame's length before anything is allocated for it.
pub fn frame_len(header: [u8; 4]) -> Result<usize, FrameError> {
    match u32::from_be_bytes(header) as usize {
        len @ 1..=MAX_FRAME => Ok(len),
        len => Err(FrameError::Size(len)),
    }
}

pub fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, FrameError> {
    serde_json::from_slice(body).map_err(|_| FrameError::Json)
}

/// Frames may carry credentials: their bytes are wiped once sent.
pub fn write_frame<T: Serialize>(w: &mut impl Write, msg: &T) -> Result<(), FrameError> {
    let bytes = Zeroizing::new(encode(msg)?);
    w.write_all(&bytes)?;
    Ok(w.flush()?)
}

pub fn read_frame<T: DeserializeOwned>(r: &mut impl Read) -> Result<T, FrameError> {
    let mut header = [0; 4];
    r.read_exact(&mut header)?;
    let mut body = Zeroizing::new(vec![0; frame_len(header)?]);
    r.read_exact(&mut body)?;
    decode(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let msg = RequestFrame {
            id: 7,
            request: Request::Hello { protocol: PROTOCOL_VERSION, client: "test".into() },
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &msg).unwrap();
        assert_eq!(&buf[..4], &((buf.len() - 4) as u32).to_be_bytes());
        assert_eq!(read_frame::<RequestFrame>(&mut buf.as_slice()).unwrap(), msg);
    }

    #[test]
    fn wire_format() {
        let req: RequestFrame = decode(br#"{"id":1,"request":{"op":"status"}}"#).unwrap();
        assert_eq!(req.request, Request::Status {});
        let resp = ResponseFrame {
            id: 1,
            response: Response::Error { code: ErrorCode::Unauthorized, message: "no".into() },
        };
        assert_eq!(
            serde_json::to_string(&resp).unwrap(),
            r#"{"id":1,"response":{"result":"error","code":"unauthorized","message":"no"}}"#
        );
    }

    #[test]
    fn connect_wire_format() {
        let req: RequestFrame = decode(
            br#"{"id":2,"request":{"op":"connect","profile":"acme","name":"Acme",
                "routing":{"routes":["10.1.0.0/16"]},
                "stack":{"kind":"openvpn","config":"client","username":"ana","password":"pw"}}}"#,
        )
        .unwrap();
        let Request::Connect { routing, stack: StackRequest::OpenVpn { password, .. }, .. } = &req.request else {
            panic!("{req:?}")
        };
        assert_eq!(routing.routes.len(), 1);
        assert_eq!(password.as_ref().map(Secret::expose), Some("pw"));
        // never printed
        assert!(!format!("{req:?}").contains("pw\""));
        let bad = br#"{"id":2,"request":{"op":"connect","profile":"a","name":"A","routing":{},
            "stack":{"kind":"openvpn","config":"","script":"x"}}}"#;
        assert!(decode::<RequestFrame>(bad).is_err());
    }

    #[test]
    fn forti_wire_format() {
        let req: RequestFrame = decode(
            br#"{"id":3,"request":{"op":"connect","profile":"acme","name":"Acme","routing":{"routes":[]},
                "stack":{"kind":"forti","gateway":{"host":"vpn.example.com","port":443},
                "username":"ana","password":"pw"}}}"#,
        )
        .unwrap();
        let Request::Connect { stack: StackRequest::Forti { gateway, password, .. }, .. } = &req.request else {
            panic!("{req:?}")
        };
        assert_eq!((gateway.host.as_str(), gateway.port), ("vpn.example.com", 443));
        assert_eq!(password.expose(), "pw");
        let answer: RequestFrame =
            decode(br#"{"id":4,"request":{"op":"answer","profile":"acme","code":"123456"}}"#).unwrap();
        assert!(!format!("{answer:?}").contains("123456"));
        // nothing the service would hand openconnect unchecked
        let extra = br#"{"id":3,"request":{"op":"connect","profile":"a","name":"A","routing":{"routes":[]},
            "stack":{"kind":"forti","gateway":{"host":"h","port":1,"pppd":"/tmp/sh"},"username":"u","password":"p"}}}"#;
        assert!(decode::<RequestFrame>(extra).is_err());
    }

    #[test]
    fn ipsec_wire_format() {
        let req: RequestFrame = decode(
            br#"{"id":5,"request":{"op":"connect","profile":"lab","name":"Lab","routing":{"routes":[]},
                "stack":{"kind":"ipsec","gateway":{"host":"vpn.example.com","host_backup":"192.0.2.10",
                "subnets":["0.0.0.0/0"],"ike":"aes256-sha256-modp2048","esp":"aes256-sha1!"},
                "username":"ana","password":"pw","psk":"k3y"}}}"#,
        )
        .unwrap();
        let Request::Connect { stack: StackRequest::Ipsec { gateway, psk, .. }, .. } = &req.request else {
            panic!("{req:?}")
        };
        assert_eq!(gateway.host_backup.as_deref(), Some("192.0.2.10"));
        assert_eq!(psk.expose(), "k3y");
        assert!(!format!("{req:?}").contains("k3y"));
        let extra = br#"{"id":5,"request":{"op":"connect","profile":"a","name":"A","routing":{"routes":[]},
            "stack":{"kind":"ipsec","gateway":{"host":"h","subnets":[],"ike":"a","esp":"b","updown":"/tmp/x"},
            "username":"u","password":"p","psk":"k"}}}"#;
        assert!(decode::<RequestFrame>(extra).is_err());
    }

    #[test]
    fn history_wire_format() {
        let req: RequestFrame = decode(br#"{"id":6,"request":{"op":"history","from":10,"to":20}}"#).unwrap();
        assert_eq!(req.request, Request::History { from: 10, to: 20 });
        let read: RequestFrame = decode(br#"{"id":7,"request":{"op":"history_settings"}}"#).unwrap();
        assert_eq!(read.request, Request::HistorySettings { enabled: None, keep_months: None });
        let set: RequestFrame = decode(br#"{"id":8,"request":{"op":"history_settings","keep_months":6}}"#).unwrap();
        assert_eq!(set.request, Request::HistorySettings { enabled: None, keep_months: Some(6) });
        let resp = ResponseFrame { id: 8, response: Response::HistorySettings { enabled: true, keep_months: 6 } };
        assert_eq!(
            serde_json::to_string(&resp).unwrap(),
            r#"{"id":8,"response":{"result":"history_settings","enabled":true,"keep_months":6}}"#
        );
        let empty = Response::History { records: vec![], marks: vec![], truncated: false };
        assert_eq!(serde_json::to_string(&empty).unwrap(), r#"{"result":"history","records":[],"marks":[]}"#);
    }

    #[test]
    fn refuses_bad_frames() {
        assert!(matches!(frame_len([0; 4]), Err(FrameError::Size(0))));
        assert!(matches!(frame_len([0xff; 4]), Err(FrameError::Size(_))));
        assert!(matches!(encode(&"x".repeat(MAX_FRAME)), Err(FrameError::Size(_))));
        assert!(matches!(read_frame::<RequestFrame>(&mut [0, 0, 0, 9, b'{'].as_slice()), Err(FrameError::Io(_))));
        for bad in [
            &br#"{"id":1,"request":{"op":"shutdown"}}"#[..],
            br#"{"id":1,"request":{"op":"status","extra":1}}"#,
            br#"{"id":1,"request":{"op":"hello","protocol":1}}"#,
            b"not json",
        ] {
            assert!(matches!(decode::<RequestFrame>(bad), Err(FrameError::Json)), "{}", String::from_utf8_lossy(bad));
        }
    }
}
