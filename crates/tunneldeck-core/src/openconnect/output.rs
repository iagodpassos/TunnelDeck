//! What openconnect prints, a line at a time: its information on standard
//! output, its errors on standard error, both into the session's file. In
//! English: it runs with `LC_ALL=C`.

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    /// The gateway no longer takes the session's cookie: the login has to be
    /// done again.
    Rejected,
    /// The gateway ended the session.
    Terminated,
    /// The gateway ended the session at the time limit of its login, the
    /// "Session authentication will expire at" openconnect showed: a new
    /// login brings it back.
    TimeLimit,
    /// Something that went wrong, said again if the session ends: the first
    /// of a failure is the most precise, the last says only that it ended.
    Error(String),
    Other,
}

// Not "Server certificate verify failed": with no trust store it comes
// every time, before the pin is checked.
const ERRORS: [&str; 6] = [
    "Failed to ",
    "getaddrinfo failed",
    "Server SSL certificate didn't match",
    "SSL connection failure",
    "Got inappropriate HTTP CONNECT response",
    "Creating SSL connection failed",
];

pub fn parse(line: &str) -> Line {
    let line = line.trim();
    if line.starts_with("Cookie was rejected by server") || line.starts_with("Cookie is no longer valid") {
        return Line::Rejected;
    }
    if line.starts_with("Session terminated by server") {
        return Line::Terminated;
    }
    // "Received server disconnect: b0 'Max time exceeded'", just before
    // "Session terminated by server"
    if let Some(why) = line.strip_prefix("Received server disconnect:")
        && why.to_ascii_lowercase().contains("max time exceeded")
    {
        return Line::TimeLimit;
    }
    if ERRORS.iter().any(|e| line.starts_with(e)) {
        let text = line.trim_end_matches("; exiting.").trim_end_matches('.');
        return Line::Error(text.chars().take(200).collect());
    }
    Line::Other
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_lines_that_matter() {
        assert_eq!(parse("Cookie was rejected by server; exiting.\n"), Line::Rejected);
        assert_eq!(parse("Cookie is no longer valid, ending session"), Line::Rejected);
        assert_eq!(parse("Session terminated by server; exiting."), Line::Terminated);
        // as the gateway ends a login of ten hours
        assert_eq!(parse("Received server disconnect: b0 'Max time exceeded'"), Line::TimeLimit);
        assert_eq!(parse("Received server disconnect: 00 'Idle timeout'"), Line::Other);
        assert_eq!(
            parse("Failed to connect to host vpn.example.com"),
            Line::Error("Failed to connect to host vpn.example.com".into())
        );
        // as it fails on a closed port
        assert_eq!(parse("Failed to connect to 127.0.0.1:9: Connection refused"), Line::Error("Failed to connect to 127.0.0.1:9: Connection refused".into()));
        assert_eq!(parse("Creating SSL connection failed"), Line::Error("Creating SSL connection failed".into()));
        assert_eq!(parse("Unknown error; exiting."), Line::Other);
        assert_eq!(parse("Server certificate verify failed: signer not found"), Line::Other);
        assert_eq!(parse("Connected as 10.70.3.4, using SSL, with DTLS in progress"), Line::Other);
        assert_eq!(parse("User cancelled (SIGINT/SIGTERM); exiting."), Line::Other);
    }
}
