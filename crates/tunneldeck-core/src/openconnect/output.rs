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
    /// A FortiGate turned the username, password or code down: openconnect
    /// asks for them again, and waits.
    BadLogin,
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
const ERRORS: [&str; 15] = [
    "Failed to ",
    // the certificate is not the one `--servercert` names
    "None of the ",
    "User input required in non-interactive mode",
    // a FortiGate's
    "Fortinet server is rejecting",
    "Ancient Fortinet server",
    "Error establishing Fortinet connection",
    "Establishing PPP tunnel over TLS failed",
    "No cookie named SVPNCOOKIE",
    "Did not receive expected svrhello",
    "svrhello status was",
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
    if line.starts_with("Invalid credentials") {
        return Line::BadLogin;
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
        // its first sentence: some go on for lines
        let text = line.split_once(". ").map_or(line, |(first, _)| first);
        let text = text.trim_end_matches("; exiting.").trim_end_matches('.');
        return Line::Error(text.chars().take(200).collect());
    }
    Line::Other
}

/// How openconnect starts the line about a packet it does not know. A
/// FortiGate's heartbeat over DTLS is one, every few seconds for as long as
/// the tunnel is up, each followed by its bytes: nothing to keep in a log.
pub const UNKNOWN_PACKET: &str = "Unexpected pre-PPP packet header";

/// Whether a line starts as one of the bytes it shows after that does,
/// `< 0000:  00 13 47 ...`: `None` while it is too short to tell.
pub fn is_dump(line: &[u8]) -> Option<bool> {
    const SHAPE: usize = "< 0000:".len();
    let fits = |(i, b): (usize, &u8)| match i {
        0 => *b == b'<',
        1 => *b == b' ',
        6 => *b == b':',
        _ => b.is_ascii_hexdigit(),
    };
    if !line.iter().take(SHAPE).enumerate().all(fits) {
        return Some(false);
    }
    (line.len() >= SHAPE).then_some(true)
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

    #[test]
    fn reads_what_a_fortigate_brings() {
        assert_eq!(parse("Invalid credentials; try again."), Line::BadLogin);
        // a code was needed and its input had ended
        assert_eq!(
            parse("User input required in non-interactive mode"),
            Line::Error("User input required in non-interactive mode".into())
        );
        assert_eq!(parse("Failed to complete authentication"), Line::Error("Failed to complete authentication".into()));
        assert_eq!(parse("Failed to establish PPP"), Line::Error("Failed to establish PPP".into()));
        assert_eq!(
            parse("Fortinet server is rejecting request for connection options. This"),
            Line::Error("Fortinet server is rejecting request for connection options".into())
        );
        // the gateway changed its certificate between the service's look and openconnect's
        let other =
            "None of the 1 fingerprint(s) specified via --servercert match server's certificate: pin-sha256:AAAA=";
        assert_eq!(parse(other), Line::Error(other.into()));
        assert_eq!(parse("Logout successful."), Line::Other);
        // the heartbeat it does not know, every few seconds
        assert_eq!(parse("Unexpected pre-PPP packet header for encap 5."), Line::Other);
        assert_eq!(is_dump(b"< 0000:  00 13 47 46 74 79 70 65  |..GFtype|\n"), Some(true));
        assert_eq!(is_dump(b"< 0010:"), Some(true));
        assert_eq!(is_dump(b"< 00"), None);
        assert_eq!(is_dump(b""), None);
        assert_eq!(is_dump(b"< html>"), Some(false));
        assert_eq!(is_dump(b"<\n"), Some(false));
        assert_eq!(parse("Got Legacy IP address 10.0.0.2"), Line::Other);
        assert_eq!(parse("WARNING: Got split-DNS domains corp.example (not yet implemented)"), Line::Other);
    }
}
