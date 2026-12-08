//! The connection to the root service.

use std::io;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use serde::Serialize;
use tunneldeck_core::ipc::{
    self, ErrorCode, FrameError, PROTOCOL_VERSION, Request, RequestFrame, Response, ResponseFrame,
};
use tunneldeck_core::session::SessionInfo;
use tunneldeck_sys::Peer;

const TIMEOUT: Duration = Duration::from_secs(5);
/// For a `watch`, which the service holds for up to 25 seconds.
const WATCH_TIMEOUT: Duration = Duration::from_secs(40);

/// Where the service is, and the user it must be running as.
#[derive(Clone, Debug)]
pub struct Endpoint {
    path: PathBuf,
    uid: u32,
}

impl Endpoint {
    /// The installed service, which runs as root.
    pub fn system() -> Self {
        Self { path: ipc::SOCKET.into(), uid: 0 }
    }

    /// A service started by hand with `tunneldeckd --dev`, as this user.
    pub fn dev(path: impl Into<PathBuf>) -> Self {
        // SAFETY: no preconditions.
        Self { path: path.into(), uid: unsafe { libc::getuid() } }
    }

    /// The installed service; debug builds can be pointed at a development
    /// one with `TUNNELDECK_SOCKET`. Release builds must ignore it: any
    /// process of this user can set an app's environment (`launchctl
    /// setenv`) and would receive the credentials meant for the service.
    pub fn from_environment() -> Self {
        match std::env::var_os("TUNNELDECK_SOCKET") {
            Some(path) if cfg!(debug_assertions) => Self::dev(path),
            _ => Self::system(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("the service is not running: {0}")]
    Unavailable(#[source] io::Error),
    #[error("the socket belongs to user {found}, not {expected}: refusing to talk to it")]
    Impostor { found: u32, expected: u32 },
    #[error(transparent)]
    Peer(#[from] tunneldeck_sys::Error),
    #[error("talking to the service: {0}")]
    Frame(#[from] FrameError),
    #[error("the service refused: {message}")]
    Refused { code: ErrorCode, message: String },
    #[error("unexpected answer from the service")]
    Unexpected,
    #[error("the installed service ({version}) is another version: update it")]
    Outdated { version: String },
    #[error("this copy of TunnelDeck is not registered with the service: update it")]
    NotRegistered,
}

#[derive(Debug)]
pub struct Client {
    stream: UnixStream,
    next_id: u64,
    pub version: String,
    pub protocol: u32,
    /// Whether the service accepts requests from this program.
    pub authorized: bool,
}

impl Client {
    pub fn connect(endpoint: &Endpoint) -> Result<Self, ServiceError> {
        let stream = UnixStream::connect(&endpoint.path).map_err(ServiceError::Unavailable)?;
        // before anything is sent: another process of this user could be
        // listening in the service's place
        let uid = Peer::of(&stream)?.uid;
        if uid != endpoint.uid {
            return Err(ServiceError::Impostor { found: uid, expected: endpoint.uid });
        }
        stream.set_read_timeout(Some(TIMEOUT)).map_err(FrameError::from)?;
        stream.set_write_timeout(Some(TIMEOUT)).map_err(FrameError::from)?;

        let mut client = Self { stream, next_id: 1, version: String::new(), protocol: 0, authorized: false };
        let name = concat!("tunneldeck-client ", env!("CARGO_PKG_VERSION")).to_owned();
        match client.request(Request::Hello { protocol: PROTOCOL_VERSION, client: name })? {
            Response::Hello { protocol, version, authorized } => {
                client.protocol = protocol;
                client.version = version;
                client.authorized = authorized;
                Ok(client)
            }
            _ => Err(ServiceError::Unexpected),
        }
    }

    pub fn request(&mut self, request: Request) -> Result<Response, ServiceError> {
        let id = self.next_id;
        self.next_id += 1;
        ipc::write_frame(&mut self.stream, &RequestFrame { id, request })?;
        let frame: ResponseFrame = ipc::read_frame(&mut self.stream)?;
        match frame.response {
            _ if frame.id != id => Err(ServiceError::Unexpected),
            Response::Error { code, message } => Err(ServiceError::Refused { code, message }),
            response => Ok(response),
        }
    }
}

/// A connection that may make requests.
pub fn ready(endpoint: &Endpoint) -> Result<Client, ServiceError> {
    let client = Client::connect(endpoint)?;
    if client.protocol != PROTOCOL_VERSION {
        return Err(ServiceError::Outdated { version: client.version });
    }
    if !client.authorized {
        return Err(ServiceError::NotRegistered);
    }
    Ok(client)
}

/// The service's connections.
pub fn sessions(endpoint: &Endpoint) -> Result<Vec<SessionInfo>, ServiceError> {
    match ready(endpoint)?.request(Request::Sessions {})? {
        Response::Sessions { sessions } => Ok(sessions),
        _ => Err(ServiceError::Unexpected),
    }
}

/// Waits until the service's sessions change from `since`, a count it gave
/// before, or about half a minute without any; returns the count then.
pub fn watch(endpoint: &Endpoint, since: u64) -> Result<u64, ServiceError> {
    let mut client = ready(endpoint)?;
    client.stream.set_read_timeout(Some(WATCH_TIMEOUT)).map_err(FrameError::from)?;
    match client.request(Request::Watch { since })? {
        Response::Changed { changes } => Ok(changes),
        _ => Err(ServiceError::Unexpected),
    }
}

/// How the service is doing, as shown to the user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Status {
    Running { version: String, pid: u32, uptime_secs: u64, dev: bool },
    NotRunning { reason: String },
    /// Another version is installed and must be updated.
    Outdated { version: String },
    /// This copy of the program is not the one registered with the service.
    Unauthorized { version: String },
    Failed { reason: String },
}

pub fn status(endpoint: &Endpoint) -> Status {
    let mut client = match Client::connect(endpoint) {
        Ok(client) => client,
        Err(e @ ServiceError::Unavailable(_)) => return Status::NotRunning { reason: e.to_string() },
        Err(e) => return Status::Failed { reason: e.to_string() },
    };
    if client.protocol != PROTOCOL_VERSION {
        return Status::Outdated { version: client.version };
    }
    if !client.authorized {
        return Status::Unauthorized { version: client.version };
    }
    match client.request(Request::Status {}) {
        Ok(Response::Status { version, pid, uptime_secs, dev }) => {
            Status::Running { version, pid, uptime_secs, dev }
        }
        Ok(_) => Status::Failed { reason: ServiceError::Unexpected.to_string() },
        Err(e) => Status::Failed { reason: e.to_string() },
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use super::*;

    #[test]
    fn refuses_a_socket_of_another_user() {
        let path = std::env::temp_dir().join(format!("td-{}.sock", std::process::id()));
        let _listener = UnixListener::bind(&path).unwrap();
        let mut endpoint = Endpoint::dev(&path);
        endpoint.uid += 1;
        assert!(matches!(Client::connect(&endpoint), Err(ServiceError::Impostor { .. })));
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(status(&Endpoint::dev(&path)), Status::NotRunning { .. }));
    }
}
