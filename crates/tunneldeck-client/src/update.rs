//! Whether a newer TunnelDeck came out: the one thing the app asks of the
//! network for itself, once a day, unless the user turned it off.
//!
//! It asks GitHub for the project's latest release. Nothing of the user's
//! goes with the question: no identifier, no count, only the request itself
//! (and so the address it comes from) and this version in the `User-Agent`,
//! which GitHub's API requires. Nothing is downloaded or installed: the
//! answer is a version number, and the app shows it.

use std::cmp::Ordering;
use std::time::Duration;

use serde::Serialize;
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig};

/// The latest release that is not a draft nor a pre-release.
pub const LATEST: &str = "https://api.github.com/repos/iagodpassos/TunnelDeck/releases/latest";

const TIMEOUT: Duration = Duration::from_secs(15);
/// The answer is a few kilobytes of JSON, most of it the release's notes.
const MAX_ANSWER: u64 = 256 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("asking GitHub for the latest version: {0}")]
    Http(String),
    #[error("GitHub's answer has no version in it")]
    Answer,
}

/// What a check found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Found {
    /// This copy's.
    pub current: String,
    /// The latest release's, without the tag's `v`.
    pub latest: String,
    /// `latest` came out after `current`.
    pub newer: bool,
    /// The release's page, with its notes and what to install.
    pub url: String,
}

/// A version as the releases are numbered: two to four numbers. Anything
/// else in the answer is refused, since the app shows it and makes an
/// address of it.
fn numbers(version: &str) -> Option<Vec<u32>> {
    let parts: Vec<u32> = version.split('.').map(|p| p.parse().ok().filter(|_| p.len() <= 6)).collect::<Option<_>>()?;
    (2..=4).contains(&parts.len()).then_some(parts)
}

/// How `a` and `b` stand, when both are versions: 0.3 and 0.3.0 are the same.
pub fn compare(a: &str, b: &str) -> Option<Ordering> {
    let (mut a, mut b) = (numbers(a)?, numbers(b)?);
    let len = a.len().max(b.len());
    a.resize(len, 0);
    b.resize(len, 0);
    Some(a.cmp(&b))
}

/// The version in GitHub's answer for a release.
fn latest_in(answer: &str) -> Result<String, UpdateError> {
    let value: serde_json::Value = serde_json::from_str(answer).map_err(|_| UpdateError::Answer)?;
    let tag = value.get("tag_name").and_then(|t| t.as_str()).ok_or(UpdateError::Answer)?;
    let version = tag.strip_prefix('v').unwrap_or(tag);
    numbers(version).map(|_| version.to_owned()).ok_or(UpdateError::Answer)
}

fn found(current: &str, latest: String) -> Found {
    Found {
        current: current.to_owned(),
        newer: compare(&latest, current) == Some(Ordering::Greater),
        // made here, not taken from the answer
        url: format!("https://github.com/iagodpassos/TunnelDeck/releases/tag/v{latest}"),
        latest,
    }
}

/// Asks for the latest release. Blocks for up to a quarter of a minute.
pub fn check() -> Result<Found, UpdateError> {
    check_at(LATEST, env!("CARGO_PKG_VERSION"))
}

fn check_at(url: &str, current: &str) -> Result<Found, UpdateError> {
    let http = |e: ureq::Error| UpdateError::Http(e.to_string());
    let agent: Agent = Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        .user_agent(format!("TunnelDeck/{current}"))
        // nowhere else than where it was sent
        .max_redirects(0)
        // trusts what the system trusts, corporate authorities included
        .tls_config(TlsConfig::builder().root_certs(RootCerts::PlatformVerifier).build())
        .build()
        .into();
    let mut response = agent.get(url).header("Accept", "application/vnd.github+json").call().map_err(http)?;
    let answer = response.body_mut().with_config().limit(MAX_ANSWER).read_to_string().map_err(http)?;
    Ok(found(current, latest_in(&answer)?))
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    use super::*;

    /// Answers one request with `answer` and reports its lines.
    fn serve(status: &'static str, answer: &'static str) -> (String, mpsc::Receiver<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}/latest", listener.local_addr().unwrap().port());
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut lines = Vec::new();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line.trim_end().is_empty() {
                    break;
                }
                lines.push(line.trim_end().to_owned());
            }
            // nobody may be listening
            let _ = tx.send(lines);
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{answer}",
                answer.len()
            )
            .unwrap();
        });
        (url, rx)
    }

    #[test]
    fn compares_versions_by_their_numbers() {
        assert_eq!(compare("0.10.0", "0.9.3"), Some(Ordering::Greater));
        assert_eq!(compare("0.3", "0.3.0"), Some(Ordering::Equal));
        assert_eq!(compare("0.2.0", "0.2.1"), Some(Ordering::Less));
        assert_eq!(compare("1.0.0", "0.99.99"), Some(Ordering::Greater));
        for odd in ["", "3", "0.3.0-rc1", "0..3", "0.3.x", "1.2.3.4.5", "0.3.0 ", "-1.2", "0.1234567"] {
            assert_eq!(compare(odd, "0.3.0"), None, "{odd:?}");
        }
    }

    #[test]
    fn reads_the_version_of_a_release() {
        assert_eq!(latest_in(r#"{"tag_name": "v0.3.0", "name": "TunnelDeck 0.3.0"}"#).unwrap(), "0.3.0");
        assert_eq!(latest_in(r#"{"tag_name": "1.2"}"#).unwrap(), "1.2");
        for odd in [
            r#"{"tag_name": "v0.3.0\"><script>"}"#,
            r#"{"tag_name": "nightly"}"#,
            r#"{"tag_name": 3}"#,
            r#"{"message": "Not Found"}"#,
            "not json",
        ] {
            assert!(matches!(latest_in(odd), Err(UpdateError::Answer)), "{odd}");
        }
    }

    #[test]
    fn says_whether_the_latest_is_newer() {
        let f = found("0.2.0", "0.3.0".into());
        assert!(f.newer);
        assert_eq!(f.url, "https://github.com/iagodpassos/TunnelDeck/releases/tag/v0.3.0");
        // a copy built from the main branch, ahead of the releases
        assert!(!found("0.3.0", "0.3.0".into()).newer);
        assert!(!found("0.4.0", "0.3.0".into()).newer);
    }

    #[test]
    fn asks_and_sends_nothing_of_the_user() {
        let (url, asked) = serve("200 OK", r#"{"tag_name": "v9.1.0", "html_url": "https://example.com/elsewhere"}"#);
        let f = check_at(&url, "0.2.0").unwrap();
        assert_eq!((f.latest.as_str(), f.newer), ("9.1.0", true));
        assert_eq!(f.url, "https://github.com/iagodpassos/TunnelDeck/releases/tag/v9.1.0");

        let lines = asked.recv().unwrap();
        assert_eq!(lines[0], "GET /latest HTTP/1.1");
        let mut names: Vec<String> =
            lines[1..].iter().map(|l| l.split_once(':').unwrap().0.to_ascii_lowercase()).collect();
        names.sort();
        assert_eq!(names, ["accept", "host", "user-agent"]);
        assert!(lines.iter().any(|l| l.eq_ignore_ascii_case("user-agent: TunnelDeck/0.2.0")));
    }

    #[test]
    fn a_refusal_or_a_move_elsewhere_is_a_failure() {
        let (url, _) = serve("403 Forbidden", r#"{"message": "API rate limit exceeded"}"#);
        assert!(matches!(check_at(&url, "0.2.0"), Err(UpdateError::Http(_))));
        let (url, _) = serve("302 Found", "");
        assert!(check_at(&url, "0.2.0").is_err());
        let (url, _) = serve("200 OK", r#"{"tag_name": "latest"}"#);
        assert!(matches!(check_at(&url, "0.2.0"), Err(UpdateError::Answer)));
    }
}
