//! The few HTTP requests of the login: one connection each, nothing
//! followed, everything bounded.

use std::io::{self, Read, Write};

use tunneldeck_core::secret::Secret;
use tunneldeck_core::sonicwall::login::USER_AGENT;

/// The most taken of an answer: the page that lists what the gateway
/// offers is a few kilobytes.
const MAX_ANSWER: u64 = 1 << 20;
const MAX_COOKIES: usize = 16;

pub trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

/// How the gateway is reached: over TLS, but for the tests.
pub trait Dial {
    fn dial(&self) -> io::Result<Box<dyn Stream>>;
}

#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// The session with the gateway's web server: its address and the cookies
/// it set.
pub struct Web<'a> {
    dial: &'a dyn Dial,
    host: String,
    cookies: Vec<(String, String)>,
}

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

/// What a header may hold of the gateway's own words: a cookie it set.
fn plain(s: &str) -> bool {
    !s.is_empty() && s.len() <= 1024 && s.bytes().all(|b| (b'!'..=b'~').contains(&b) && b != b';' && b != b',')
}

impl<'a> Web<'a> {
    pub fn new(dial: &'a dyn Dial, host: String) -> Self {
        Self { dial, host, cookies: Vec::new() }
    }

    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.cookies.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    pub fn get(&mut self, path: &str) -> io::Result<Answer> {
        self.request("GET", path, None, &[])
    }

    pub fn post(&mut self, path: &str, body: &Secret, extra: &[(&str, &str)]) -> io::Result<Answer> {
        self.request("POST", path, Some(body), extra)
    }

    fn request(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&Secret>,
        extra: &[(&str, &str)],
    ) -> io::Result<Answer> {
        let mut head = format!(
            "{method} {path} HTTP/1.0\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\nConnection: close\r\n",
            self.host
        );
        if !self.cookies.is_empty() {
            let all: Vec<String> = self.cookies.iter().map(|(n, v)| format!("{n}={v}")).collect();
            head.push_str(&format!("Cookie: {}\r\n", all.join("; ")));
        }
        for (name, value) in extra {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        if let Some(body) = body {
            head.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
            head.push_str(&format!("Content-Length: {}\r\n", body.expose().len()));
        }
        head.push_str("\r\n");

        let mut stream = self.dial.dial()?;
        stream.write_all(head.as_bytes())?;
        if let Some(body) = body {
            stream.write_all(body.expose().as_bytes())?;
        }
        stream.flush()?;
        let mut raw = Vec::new();
        match stream.take(MAX_ANSWER).read_to_end(&mut raw) {
            Ok(_) => {}
            // a server that closes without saying so first, or in a hurry:
            // what came is the answer, when its head came whole
            Err(_) if raw.windows(4).any(|w| w == b"\r\n\r\n") => {}
            Err(e) => return Err(e),
        }
        let answer = parse(&raw)?;
        for (name, value) in &answer.headers {
            if name.eq_ignore_ascii_case("Set-Cookie") {
                self.keep(value);
            }
        }
        Ok(answer)
    }

    fn keep(&mut self, header: &str) {
        let pair = header.split(';').next().unwrap_or("");
        let Some((name, value)) = pair.split_once('=') else { return };
        let (name, value) = (name.trim(), value.trim());
        if !plain(name) || name.contains('=') {
            return;
        }
        self.cookies.retain(|(n, _)| n != name);
        // an empty value takes the cookie back
        if plain(value) && self.cookies.len() < MAX_COOKIES {
            self.cookies.push((name.to_owned(), value.to_owned()));
        }
    }
}

fn parse(raw: &[u8]) -> io::Result<Answer> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| bad("the gateway's answer has no end"))?;
    let head = String::from_utf8_lossy(&raw[..end]);
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.strip_prefix("HTTP/1."))
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| bad("the gateway did not answer in HTTP"))?;
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
        .take(128)
        .collect();
    Ok(Answer { status, headers, body: String::from_utf8_lossy(&raw[end + 4..]).into_owned() })
}

#[cfg(test)]
pub mod tests {
    use std::net::{TcpListener, TcpStream};
    use std::sync::mpsc;

    use super::*;

    /// Plain TCP to a gateway of the test's own.
    pub struct Local(pub u16);

    impl Dial for Local {
        fn dial(&self) -> io::Result<Box<dyn Stream>> {
            Ok(Box::new(TcpStream::connect(("127.0.0.1", self.0))?))
        }
    }

    /// A gateway that answers each request with what `script` gives for
    /// it, in order, and hands the requests it got to the test.
    pub fn gateway(script: Vec<String>) -> (u16, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for answer in script {
                let Ok((mut conn, _)) = listener.accept() else { return };
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                // the head, then as much body as it announced
                let request = loop {
                    let n = conn.read(&mut buf).unwrap_or(0);
                    got.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&got).into_owned();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .and_then(|l| l.parse::<usize>().ok())
                            .unwrap_or(0);
                        if got.len() >= end + 4 + length || n == 0 {
                            break text;
                        }
                    } else if n == 0 {
                        break text;
                    }
                };
                let _ = tx.send(request);
                let _ = conn.write_all(answer.as_bytes());
            }
        });
        (port, rx)
    }

    pub fn answer(headers: &str, body: &str) -> String {
        format!("HTTP/1.0 200 OK\r\nServer: SonicWALL SSLVPN Web Server\r\n{headers}\r\n{body}")
    }

    #[test]
    fn sends_what_it_must_and_keeps_the_cookies() {
        let (port, requests) = gateway(vec![
            answer("Set-Cookie: swap=abc123; path=/; secure\r\nSet-Cookie: bad name=x\r\nX-NE-tf: 1\r\n", ""),
            answer("Set-Cookie: swap=; path=/\r\n", "Route = 10.0.0.0/8\n"),
        ]);
        let dial = Local(port);
        let mut web = Web::new(&dial, "vpn.example.com:4433".into());
        let first = web.post("/cgi-bin/userLogin", &Secret::new("a=b"), &[("X-NE-SESSIONPROMPT", "true")]).unwrap();
        assert_eq!(first.status, 200);
        assert!(first.headers.iter().any(|(n, v)| n == "X-NE-tf" && v == "1"));
        assert_eq!(web.cookie("swap"), Some("abc123"));

        let sent = requests.recv().unwrap();
        assert!(sent.starts_with("POST /cgi-bin/userLogin HTTP/1.0\r\nHost: vpn.example.com:4433\r\n"), "{sent}");
        assert!(sent.contains("\r\nX-NE-SESSIONPROMPT: true\r\n"));
        assert!(sent.contains("\r\nContent-Length: 3\r\n"));
        assert!(sent.ends_with("\r\n\r\na=b"));
        assert!(!sent.contains("Cookie:"));

        let second = web.get("/cgi-bin/sslvpnclient").unwrap();
        assert_eq!(second.body, "Route = 10.0.0.0/8\n");
        assert!(requests.recv().unwrap().contains("\r\nCookie: swap=abc123\r\n"));
        // taken back by the gateway
        assert_eq!(web.cookie("swap"), None);
    }

    #[test]
    fn what_is_not_an_answer_is_an_error() {
        for raw in ["", "SSH-2.0-OpenSSH\r\n\r\n", "HTTP/1.0 200 OK\r\nno end"] {
            let (port, _requests) = gateway(vec![raw.to_owned()]);
            let dial = Local(port);
            assert!(Web::new(&dial, "h".into()).get("/").is_err(), "{raw:?}");
        }
    }
}
