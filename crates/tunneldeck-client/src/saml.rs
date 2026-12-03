//! Logging in to a Cisco gateway with SAML, up to the session cookie.
//!
//! The HTTP around the login is here; the login page itself is shown by the
//! app's browser. The protocol is in [`tunneldeck_core::cisco`].

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;
use tunneldeck_core::cisco::{self, ConfigAuthError, InitAnswer, Platform, SamlLogin};
use tunneldeck_core::secret::Secret;
use ureq::tls::{RootCerts, TlsConfig};
use ureq::{Agent, ResponseExt};
use zeroize::Zeroizing;

use crate::{paths, store};

const TIMEOUT: Duration = Duration::from_secs(30);
/// The answers are a few kilobytes.
const MAX_ANSWER: u64 = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    #[error("{step}: {reason}")]
    Http { step: &'static str, reason: String },
    #[error(transparent)]
    ConfigAuth(#[from] ConfigAuthError),
    #[error("the gateway moved to {0}, which is not an https address")]
    NotHttps(String),
    #[error("the gateway keeps asking for a client certificate")]
    Certificate,
}

fn http(step: &'static str) -> impl FnOnce(ureq::Error) -> LoginError {
    move |e| LoginError::Http { step, reason: e.to_string() }
}

/// A login waiting for the browser's token.
pub struct Login {
    agent: Agent,
    vpn_url: String,
    platform: Platform,
    version: String,
    /// What the gateway set during `init`, sent back with the token.
    cookies: Zeroizing<String>,
    saml: SamlLogin,
}

/// What `openconnect` needs to open the tunnel.
#[derive(Debug)]
pub struct Session {
    /// The URL to connect to.
    pub host: String,
    pub cookie: Secret,
    /// For `--servercert`.
    pub fingerprint: String,
    /// For `--useragent`: the gateway must see the same client as during
    /// the login.
    pub user_agent: String,
    /// For `--version-string`.
    pub version: String,
    pub message: String,
}

impl Login {
    /// Finds the gateway and asks it how to log in.
    pub fn begin(server: &str, usergroup: &str) -> Result<Login, LoginError> {
        let entry = cisco::entry_url(server, usergroup);
        Self::begin_at(&entry, usergroup, Platform::current(), cisco::DEFAULT_VERSION, true)
    }

    fn begin_at(
        entry: &str,
        usergroup: &str,
        platform: Platform,
        version: &str,
        https_only: bool,
    ) -> Result<Login, LoginError> {
        // a plain GET, as a browser would send, only to follow the redirects
        let probe = agent(None).get(entry).call().map_err(http("finding the gateway"))?;
        let vpn_url = cisco::vpn_url(&probe.get_uri().to_string(), usergroup)?;
        if https_only && !vpn_url.starts_with("https://") {
            return Err(LoginError::NotHttps(vpn_url));
        }

        let agent = agent(Some(platform.user_agent(version)));
        let mut cookies = Zeroizing::new(String::new());
        let mut cert_failed = false;
        let saml = loop {
            let request = cisco::init_request(&vpn_url, usergroup, platform, version, cert_failed);
            let answer = post(&agent, &vpn_url, &request, None, Some(&mut cookies), "asking how to log in")?;
            match cisco::parse_init_answer(&answer)? {
                InitAnswer::Saml(saml) => break saml,
                InitAnswer::CertificateRequested if !cert_failed => cert_failed = true,
                InitAnswer::CertificateRequested => return Err(LoginError::Certificate),
            }
        };
        Ok(Login { agent, vpn_url, platform, version: version.to_owned(), cookies, saml })
    }

    /// Where the browser goes and what it waits for.
    pub fn saml(&self) -> &SamlLogin {
        &self.saml
    }

    /// Trades the token the browser got for the session.
    pub fn finish(self, token: &Secret) -> Result<Session, LoginError> {
        let reply = cisco::auth_reply(&self.saml.opaque, token, &computer_name(), self.platform, &self.version);
        let answer = post(&self.agent, &self.vpn_url, &reply, Some(&self.cookies), None, "sending the login")?;
        let complete = cisco::parse_complete(&answer)?;
        Ok(Session {
            user_agent: self.platform.user_agent(&self.version),
            host: self.vpn_url,
            cookie: complete.session_token,
            fingerprint: complete.server_cert_hash,
            version: self.version,
            message: complete.message,
        })
    }
}

fn agent(user_agent: Option<String>) -> Agent {
    let config = Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        // trusts what the system trusts, corporate authorities included
        .tls_config(TlsConfig::builder().root_certs(RootCerts::PlatformVerifier).build());
    match user_agent {
        Some(ua) => config.user_agent(ua).build().into(),
        None => config.build().into(),
    }
}

/// Sends a config-auth request with the headers AnyConnect sends. The
/// cookies set by the answer are added to `keep`.
fn post(
    agent: &Agent,
    url: &str,
    body: &str,
    cookies: Option<&Zeroizing<String>>,
    keep: Option<&mut Zeroizing<String>>,
    step: &'static str,
) -> Result<Zeroizing<String>, LoginError> {
    let mut request = agent
        .post(url)
        .header("Accept", "*/*")
        .header("Accept-Encoding", "identity")
        .header("X-Transcend-Version", "1")
        .header("X-Aggregate-Auth", "1")
        .header("X-Support-HTTP-Auth", "true")
        // not what the body is, but what AnyConnect says
        .content_type("application/x-www-form-urlencoded");
    if let Some(cookies) = cookies.filter(|c| !c.is_empty()) {
        request = request.header("Cookie", cookies.as_str());
    }
    let mut response = request.send(body.as_bytes()).map_err(http(step))?;
    if let Some(keep) = keep {
        for value in response.headers().get_all("set-cookie") {
            // the name and value; the attributes do not matter for one exchange
            let pair = value.to_str().unwrap_or("").split(';').next().unwrap_or("").trim();
            if pair.contains('=') && !pair.starts_with('=') {
                if !keep.is_empty() {
                    keep.push_str("; ");
                }
                keep.push_str(pair);
            }
        }
    }
    let text = response.body_mut().with_config().limit(MAX_ANSWER).read_to_string().map_err(http(step))?;
    Ok(Zeroizing::new(text))
}

/// Sent with the token, as AnyConnect does.
fn computer_name() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: the pointer and length describe `buf`, which outlives the call.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return String::new();
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

/// The file [`export`] writes, in the format of `openconnect-saml
/// --authenticate json` plus what makes openconnect look like the client
/// that logged in.
#[derive(Serialize)]
struct Exported<'a> {
    host: &'a str,
    cookie: &'a Secret,
    fingerprint: &'a str,
    useragent: &'a str,
    version: &'a str,
}

/// Saves a session for `openconnect --cookie-on-stdin` in a directory only
/// the user can enter, and returns the file.
pub fn export(profile_id: &str, session: &Session) -> io::Result<PathBuf> {
    let dir = paths::runtime_dir().ok_or_else(|| io::Error::other("there is no private temporary directory"))?;
    private_dir(&dir)?;
    let path = dir.join(format!("{profile_id}.session.json"));
    let exported = Exported {
        host: &session.host,
        cookie: &session.cookie,
        fingerprint: &session.fingerprint,
        useragent: &session.user_agent,
        version: &session.version,
    };
    let json = Zeroizing::new(serde_json::to_vec_pretty(&exported).map_err(io::Error::other)?);
    store::write_private(&path, &json)?;
    Ok(path)
}

/// Creates `dir` if needed, and checks that only the user can enter it.
fn private_dir(dir: &Path) -> io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let meta = fs::symlink_metadata(dir)?;
    // SAFETY: getuid has no preconditions.
    let me = unsafe { libc::getuid() };
    if !meta.is_dir() || meta.uid() != me || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other(format!("{} is not a private directory", dir.display())));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::mpsc;
    use std::thread;

    use tunneldeck_core::cisco::fixtures::{COMPLETE, INIT_ANSWER, OPAQUE};

    use super::*;

    struct Request {
        line: String,
        headers: Vec<(String, String)>,
        body: String,
    }

    impl Request {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
        }
    }

    fn read_request(stream: &TcpStream) -> Request {
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let mut headers = Vec::new();
        loop {
            let mut h = String::new();
            reader.read_line(&mut h).unwrap();
            let h = h.trim_end();
            if h.is_empty() {
                break;
            }
            let (n, v) = h.split_once(':').unwrap();
            headers.push((n.trim().to_owned(), v.trim().to_owned()));
        }
        let mut request = Request { line: line.trim_end().to_owned(), headers, body: String::new() };
        let len: usize = request.header("content-length").map_or(0, |l| l.parse().unwrap());
        let mut body = vec![0; len];
        reader.read_exact(&mut body).unwrap();
        request.body = String::from_utf8(body).unwrap();
        request
    }

    /// Answers one connection per entry of `answers`, in order, and reports
    /// the requests.
    fn serve(answers: Vec<String>) -> (u16, mpsc::Receiver<Request>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for answer in answers {
                let (mut stream, _) = listener.accept().unwrap();
                let request = read_request(&stream);
                tx.send(request).unwrap();
                stream.write_all(answer.as_bytes()).unwrap();
            }
        });
        (port, rx)
    }

    fn answer(status: &str, extra: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: text/xml\r\n{extra}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn logs_in_like_anyconnect() {
        let (gateway, gw_requests) = serve(vec![
            answer("200 OK", "", "<html></html>"),
            answer("200 OK", "Set-Cookie: webvpncontext=ctx1; path=/; secure\r\nSet-Cookie: other=2\r\n", INIT_ANSWER),
            answer("200 OK", "", COMPLETE),
        ]);
        let redirect = format!("Location: http://127.0.0.1:{gateway}/landing?x=1\r\n");
        let (entry, entry_requests) = serve(vec![answer("302 Found", &redirect, "")]);

        let login = Login::begin_at(&format!("http://127.0.0.1:{entry}/STAFF"), "STAFF", Platform::MAC, "4.7.00136", false)
            .unwrap();
        assert_eq!(login.saml().token_cookie, "acSamlv2Token");
        let session = login.finish(&Secret::new("sso-token-value")).unwrap();

        // the probe carries none of AnyConnect's headers
        let probe = entry_requests.recv().unwrap();
        assert_eq!(probe.line, "GET /STAFF HTTP/1.1");
        assert_eq!(probe.header("x-aggregate-auth"), None);
        assert_eq!(gw_requests.recv().unwrap().line, "GET /landing?x=1 HTTP/1.1");

        let init = gw_requests.recv().unwrap();
        assert_eq!(init.line, "POST /STAFF HTTP/1.1");
        assert_eq!(init.header("user-agent"), Some("AnyConnect Darwin_i386 4.7.00136"));
        assert_eq!(init.header("x-aggregate-auth"), Some("1"));
        assert_eq!(init.header("x-transcend-version"), Some("1"));
        assert_eq!(init.header("content-type"), Some("application/x-www-form-urlencoded"));
        assert_eq!(init.header("cookie"), None);
        assert!(init.body.contains(&format!("<group-access>http://127.0.0.1:{gateway}/STAFF</group-access>")));

        let reply = gw_requests.recv().unwrap();
        assert_eq!(reply.header("cookie"), Some("webvpncontext=ctx1; other=2"));
        assert!(reply.body.contains(OPAQUE));
        assert!(reply.body.contains("<sso-token>sso-token-value</sso-token>"));

        assert_eq!(session.host, format!("http://127.0.0.1:{gateway}/STAFF"));
        assert_eq!(session.cookie.expose(), "0A1B2C@98765@ABCD@0123456789ABCDEF");
        assert!(session.fingerprint.starts_with("pin-sha256:"));
        assert_eq!((session.user_agent.as_str(), session.version.as_str()), ("AnyConnect Darwin_i386 4.7.00136", "4.7.00136"));
    }

    #[test]
    fn retries_without_a_certificate_and_reports_refusals() {
        let cert = r#"<config-auth type="auth-request"><client-cert-request/></config-auth>"#;
        let refused = r#"<config-auth type="auth-request"><opaque/><auth id="main"><error>Group locked</error></auth></config-auth>"#;
        let (gateway, requests) = serve(vec![
            answer("200 OK", "", ""),
            answer("200 OK", "", cert),
            answer("200 OK", "", refused),
        ]);
        let e = Login::begin_at(&format!("http://127.0.0.1:{gateway}/G"), "G", Platform::LINUX, "1", false).err().unwrap();
        assert!(matches!(&e, LoginError::ConfigAuth(ConfigAuthError::Refused(r)) if r == "Group locked"), "{e}");
        requests.recv().unwrap();
        assert!(!requests.recv().unwrap().body.contains("client-cert-fail"));
        assert!(requests.recv().unwrap().body.contains("<client-cert-fail/>"));
    }

    #[test]
    fn insists_on_https_and_reports_http_errors() {
        let (gateway, _requests) = serve(vec![answer("200 OK", "", "")]);
        let e = Login::begin_at(&format!("http://127.0.0.1:{gateway}/G"), "G", Platform::MAC, "1", true).err().unwrap();
        assert!(matches!(e, LoginError::NotHttps(_)), "{e}");

        let (gateway, _requests) = serve(vec![answer("200 OK", "", ""), answer("403 Forbidden", "", "")]);
        let e = Login::begin_at(&format!("http://127.0.0.1:{gateway}/G"), "G", Platform::MAC, "1", false).err().unwrap();
        assert_eq!(e.to_string(), "asking how to log in: http status: 403");
    }

    #[test]
    fn exports_privately() {
        let dir = std::env::temp_dir().join(format!("tunneldeck-saml-{}", std::process::id()));
        private_dir(&dir).unwrap();
        private_dir(&dir).unwrap();
        fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        assert!(private_dir(&dir).is_err());
        fs::remove_dir(&dir).unwrap();

        let session = Session {
            host: "https://gw1.vpn.example.com/STAFF".into(),
            cookie: Secret::new("c@1"),
            fingerprint: "pin-sha256:abc".into(),
            user_agent: "AnyConnect Darwin_i386 4.7.00136".into(),
            version: "4.7.00136".into(),
            message: String::new(),
        };
        let exported = Exported {
            host: &session.host,
            cookie: &session.cookie,
            fingerprint: &session.fingerprint,
            useragent: &session.user_agent,
            version: &session.version,
        };
        let v: serde_json::Value = serde_json::from_slice(&serde_json::to_vec(&exported).unwrap()).unwrap();
        assert_eq!(v["cookie"], "c@1");
        assert_eq!(v["host"], "https://gw1.vpn.example.com/STAFF");
        assert!(!format!("{session:?}").contains("c@1"));
    }
}
