use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tunneldeck_core::ipc::{
    self, ErrorCode, FrameError, PROTOCOL_VERSION, Request, RequestFrame, Response, ResponseFrame,
};
use tunneldeck_sys::Peer;

use crate::config::Policy;
use crate::session::Manager;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_CLIENTS: usize = 32;
/// To say hello, to finish a message once started, and to take an answer.
const PROMPT: Duration = Duration::from_secs(5);
/// Between messages.
const IDLE: Duration = Duration::from_secs(300);
/// The longest a `watch` is held without a change: well within the
/// client's patience, and proof that the service still answers.
const WATCH: Duration = Duration::from_secs(25);

/// Creates the socket, reachable only by the allowed user.
pub fn bind(path: &Path, policy: &Policy) -> anyhow::Result<UnixListener> {
    let dir = path.parent().context("the socket needs a directory")?;
    // others need to get through the service's directory, not to list
    // anything private in it
    let mode = if policy.dev { 0o700 } else { 0o755 };
    fs::DirBuilder::new().recursive(true).mode(mode).create(dir).with_context(|| dir.display().to_string())?;
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_socket() => bail!("{} exists and is not a socket", path.display()),
        Ok(_) if std::os::unix::net::UnixStream::connect(path).is_ok() => {
            bail!("another instance is listening on {}", path.display())
        }
        Ok(_) => fs::remove_file(path)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| path.display().to_string()),
    }
    // the window before the mode is narrowed does not matter: every
    // connection has its user checked
    let listener = UnixListener::bind(path).with_context(|| path.display().to_string())?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    if !policy.dev {
        std::os::unix::fs::chown(path, Some(policy.uid), None)?;
    }
    Ok(listener)
}

struct Shared {
    policy: Policy,
    /// By the wall clock: a monotonic one stops while the Mac sleeps.
    started: SystemTime,
    manager: Arc<Manager>,
}

pub async fn serve(listener: UnixListener, policy: Policy, manager: Arc<Manager>) -> anyhow::Result<()> {
    let shared = Arc::new(Shared { policy, started: SystemTime::now(), manager });
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    loop {
        let slot = slots.clone().acquire_owned().await?;
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                // out of descriptors, most likely: let some clients go
                eprintln!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            let _slot = slot;
            match client(stream, &shared).await {
                Err(e) if !e.is_gone() => eprintln!("client: {e}"),
                _ => {}
            }
        });
    }
}

#[derive(Debug, thiserror::Error)]
enum ClientError {
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error(transparent)]
    Peer(#[from] tunneldeck_sys::Error),
    #[error("refused user {0}")]
    WrongUser(u32),
    #[error("timed out")]
    TimedOut,
}

impl ClientError {
    /// The client went away before its answer: the app, quitting while it
    /// waits for a change, which is how a watch ends.
    fn is_gone(&self) -> bool {
        matches!(self, ClientError::Frame(FrameError::Io(e))
            if matches!(e.kind(), io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset))
    }
}

impl From<io::Error> for ClientError {
    fn from(e: io::Error) -> Self {
        ClientError::Frame(e.into())
    }
}

impl From<tokio::time::error::Elapsed> for ClientError {
    fn from(_: tokio::time::error::Elapsed) -> Self {
        ClientError::TimedOut
    }
}

async fn client(mut stream: UnixStream, shared: &Shared) -> Result<(), ClientError> {
    let peer = Peer::of(&stream)?;
    if peer.uid != shared.policy.uid {
        return Err(ClientError::WrongUser(peer.uid));
    }
    let authorized = match &shared.policy.clients {
        None => true,
        // a program that cannot be identified is just not authorized
        Some(clients) => peer.is_one_of(clients).unwrap_or_else(|e| {
            eprintln!("client: {e}");
            false
        }),
    };

    let mut greeted = false;
    loop {
        let wait = if greeted { IDLE } else { PROMPT };
        let frame = match timeout(wait, read_frame(&mut stream)).await {
            Ok(Ok(Some(frame))) => frame,
            Ok(Ok(None)) => return Ok(()),
            Ok(Err(e @ FrameError::Io(_))) => return Err(e.into()),
            // the stream may be out of step from here on
            Ok(Err(e)) => {
                let response = refuse(ErrorCode::BadRequest, &e.to_string());
                return send(&mut stream, &ResponseFrame { id: 0, response }).await;
            }
            // an idle client is free to leave; a silent one is not
            Err(_) if greeted => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        if let Request::Watch { since } = frame.request
            && authorized
            && greeted
        {
            shared.manager.changed_since(since, WATCH).await;
        }
        let response = respond(frame.request, authorized, &mut greeted, shared);
        send(&mut stream, &ResponseFrame { id: frame.id, response }).await?;
    }
}

fn respond(request: Request, authorized: bool, greeted: &mut bool, shared: &Shared) -> Response {
    match request {
        Request::Hello { protocol, .. } => {
            *greeted = protocol == PROTOCOL_VERSION;
            Response::Hello { protocol: PROTOCOL_VERSION, version: VERSION.into(), authorized }
        }
        _ if !authorized => refuse(ErrorCode::Unauthorized, "this program is not registered with the service"),
        _ if !*greeted => refuse(ErrorCode::ProtocolMismatch, "say hello with the same protocol version first"),
        Request::Status {} => Response::Status {
            version: VERSION.into(),
            pid: std::process::id(),
            uptime_secs: SystemTime::now().duration_since(shared.started).unwrap_or_default().as_secs(),
            dev: shared.policy.dev,
        },
        Request::Connect { profile, name, routing, stack } => {
            match shared.manager.connect(profile, name, routing, stack) {
                Ok(()) => Response::Accepted {},
                Err(e) => refuse(e.code(), &e.to_string()),
            }
        }
        Request::Disconnect { profile } => match shared.manager.disconnect(&profile) {
            Ok(()) => Response::Accepted {},
            Err(e) => refuse(e.code(), &e.to_string()),
        },
        Request::Sessions {} => Response::Sessions { sessions: shared.manager.sessions() },
        Request::Answer { profile, code } => match shared.manager.answer(&profile, code) {
            Ok(()) => Response::Accepted {},
            Err(e) => refuse(e.code(), &e.to_string()),
        },
        Request::Clean {} => Response::Cleaned { removed: shared.manager.clean() },
        // the waiting is done by then
        Request::Watch { .. } => Response::Changed { changes: shared.manager.changes() },
        Request::History { from, to } => {
            let page = shared.manager.history(from, to);
            Response::History { records: page.records, marks: page.marks, truncated: page.truncated }
        }
        Request::HistorySettings { enabled, keep_months } => match shared.manager.history_settings(enabled, keep_months) {
            Ok(s) => Response::HistorySettings { enabled: s.enabled, keep_months: s.keep_months },
            Err(e) => refuse(ErrorCode::Refused, &e),
        },
        Request::HistoryClear {} => match shared.manager.clear_history() {
            Ok(()) => Response::Accepted {},
            Err(e) => refuse(ErrorCode::Unavailable, &e),
        },
    }
}

fn refuse(code: ErrorCode, message: &str) -> Response {
    Response::Error { code, message: message.into() }
}

async fn send(stream: &mut UnixStream, frame: &ResponseFrame) -> Result<(), ClientError> {
    let bytes = ipc::encode(frame)?;
    Ok(timeout(PROMPT, stream.write_all(&bytes)).await??)
}

/// `None` when the client left between messages.
async fn read_frame(stream: &mut UnixStream) -> Result<Option<RequestFrame>, FrameError> {
    let mut header = [0; 4];
    match stream.read(&mut header).await? {
        0 => return Ok(None),
        // once started, a message has to arrive promptly
        n => timeout(PROMPT, stream.read_exact(&mut header[n..])).await.map_err(|_| stalled())??,
    };
    let mut body = vec![0; ipc::frame_len(header)?];
    timeout(PROMPT, stream.read_exact(&mut body)).await.map_err(|_| stalled())??;
    ipc::decode(&body).map(Some)
}

fn stalled() -> FrameError {
    io::Error::from(io::ErrorKind::TimedOut).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shared(f: &crate::session::tests::Fixture) -> Shared {
        Shared { policy: Policy::dev(501, vec![]), started: SystemTime::now(), manager: f.mgr.clone() }
    }

    fn hello(protocol: u32) -> Request {
        Request::Hello { protocol, client: "test".into() }
    }

    fn code(r: Response) -> Option<ErrorCode> {
        match r {
            Response::Error { code, .. } => Some(code),
            _ => None,
        }
    }

    #[tokio::test]
    async fn unauthorized_programs_only_get_a_hello() {
        let f = crate::session::tests::fixture();
        let (s, mut greeted) = (shared(&f), false);
        let r = respond(hello(PROTOCOL_VERSION), false, &mut greeted, &s);
        assert!(matches!(r, Response::Hello { authorized: false, .. }));
        assert_eq!(code(respond(Request::Status {}, false, &mut greeted, &s)), Some(ErrorCode::Unauthorized));
        let connect = Request::Connect {
            profile: "acme".into(),
            name: "Acme".into(),
            routing: crate::session::tests::routing(),
            stack: crate::session::tests::request("pw"),
        };
        assert_eq!(code(respond(connect, false, &mut greeted, &s)), Some(ErrorCode::Unauthorized));
        assert!(f.mgr.sessions().is_empty());
    }

    #[tokio::test]
    async fn the_protocol_is_agreed_on_first() {
        let f = crate::session::tests::fixture();
        let (s, mut greeted) = (shared(&f), false);
        let status = || Request::Status {};
        assert_eq!(code(respond(status(), true, &mut greeted, &s)), Some(ErrorCode::ProtocolMismatch));
        respond(hello(PROTOCOL_VERSION + 1), true, &mut greeted, &s);
        assert_eq!(code(respond(status(), true, &mut greeted, &s)), Some(ErrorCode::ProtocolMismatch));
        respond(hello(PROTOCOL_VERSION), true, &mut greeted, &s);
        assert!(matches!(respond(status(), true, &mut greeted, &s), Response::Status { dev: true, .. }));
    }

    #[tokio::test]
    async fn watching_takes_a_registered_client() {
        let f = crate::session::tests::fixture();
        let (s, mut greeted) = (shared(&f), false);
        let watch = || Request::Watch { since: 3 };
        assert_eq!(code(respond(watch(), false, &mut greeted, &s)), Some(ErrorCode::Unauthorized));
        assert_eq!(code(respond(watch(), true, &mut greeted, &s)), Some(ErrorCode::ProtocolMismatch));
        respond(hello(PROTOCOL_VERSION), true, &mut greeted, &s);
        assert_eq!(respond(watch(), true, &mut greeted, &s), Response::Changed { changes: 0 });
    }

    #[tokio::test]
    async fn connects_and_lists() {
        let f = crate::session::tests::fixture();
        let (s, mut greeted) = (shared(&f), false);
        respond(hello(PROTOCOL_VERSION), true, &mut greeted, &s);
        let connect = || Request::Connect {
            profile: "acme".into(),
            name: "Acme".into(),
            routing: crate::session::tests::routing(),
            stack: crate::session::tests::request("pw"),
        };
        assert!(matches!(respond(connect(), true, &mut greeted, &s), Response::Accepted {}));
        assert_eq!(code(respond(connect(), true, &mut greeted, &s)), Some(ErrorCode::Busy));
        let Response::Sessions { sessions } = respond(Request::Sessions {}, true, &mut greeted, &s) else { panic!() };
        assert_eq!(sessions[0].id, "acme");
        let gone = Request::Disconnect { profile: "nobody".into() };
        assert_eq!(code(respond(gone, true, &mut greeted, &s)), Some(ErrorCode::NotFound));
    }
}
