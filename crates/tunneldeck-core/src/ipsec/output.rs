//! What charon logs, a line at a time (level 1, with a date):
//! `Dec  3 20:14:24 11[IKE] installing new virtual IP 10.99.250.1`.
//!
//! Only the text after the thread and subsystem counts, and only from its
//! start: the gateway's own messages are logged too (`XAuth message: ...`),
//! and must not pass for charon's.

use std::net::Ipv4Addr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    /// The gateway asks for a one-time code, which charon (patched) waits
    /// for in `/etc/ipsec.otp`.
    CodeAsked,
    /// It waited for the code in vain.
    CodeTimedOut,
    /// The gateway's prompt, when it asks for a code (`XAuth message:`), in
    /// its own words: charon without the patch logs it and answers with the
    /// password again, which the gateway turns down.
    CodePrompt(String),
    /// It gave up on a login that did not finish in time (30 s after the
    /// first round, unless built with more), and starts over.
    LoginTimedOut,
    Tun(String),
    VirtualIp(Ipv4Addr),
    /// The gateway never answered: charon gave up on the IKE_SA. Not "giving
    /// up after N retransmits", which also ends a dead peer's established SA.
    NoAnswer,
    /// The gateway turned the XAuth login down.
    Refused,
    /// Something else that failed, worth telling.
    Failed(String),
    Other,
}

/// The message itself: after `NN[ABC] `.
fn message(line: &str) -> &str {
    let line = line.trim_end_matches(['\r', '\n']);
    let Some(open) = line.find('[') else { return "" };
    let tag = &line[open + 1..];
    match tag.get(..5) {
        Some(t) if t.as_bytes()[..3].iter().all(u8::is_ascii_uppercase) && &t[3..] == "] " => &tag[5..],
        _ => "",
    }
}

/// The words the patch looks for too, in the gateway's prompt ("Email
/// Code", "Token", "TOTP:"); kept short, as it goes in a message.
fn code_prompt(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    if !["totp", "email", "code", "token", "otp"].iter().any(|w| lower.contains(w)) {
        return None;
    }
    let text: String = text.trim().chars().filter(|c| !c.is_control()).take(60).collect();
    Some(text.trim_end_matches(':').trim().to_owned())
}

pub fn parse(line: &str) -> Line {
    let msg = message(line);
    if msg.starts_with("xauth-totp: OTP challenge detected") {
        return Line::CodeAsked;
    }
    if msg.starts_with("xauth-totp: timeout waiting") {
        return Line::CodeTimedOut;
    }
    if let Some(prompt) = msg.strip_prefix("XAuth message: ").and_then(code_prompt) {
        return Line::CodePrompt(prompt);
    }
    if msg.starts_with("peer did not initiate expected exchange") {
        return Line::LoginTimedOut;
    }
    if let Some(name) = msg.strip_prefix("created TUN device: ") {
        return Line::Tun(name.trim().to_owned());
    }
    if let Some(ip) = msg.strip_prefix("installing new virtual IP ").and_then(|s| s.trim().parse().ok()) {
        return Line::VirtualIp(ip);
    }
    if msg.starts_with("establishing IKE_SA failed, peer not responding") {
        return Line::NoAnswer;
    }
    // "(myself) failed" is also logged when the gateway goes on to ask for a
    // code, and when it succeeds after all: only what ends the SA counts
    if msg.starts_with("received AUTHENTICATION_FAILED") || msg.starts_with("XAuth authentication of") && msg.ends_with("failed") && !msg.contains("(myself)") {
        return Line::Refused;
    }
    if msg.starts_with("no shared key found")
        || msg.starts_with("received NO_PROPOSAL_CHOSEN")
        || msg.starts_with("no proposal chosen")
        || msg.starts_with("establishing connection") && msg.ends_with("failed")
        || msg.starts_with("unable to resolve")
    {
        return Line::Failed(msg.trim().to_owned());
    }
    Line::Other
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_charons_lines() {
        assert_eq!(parse("Dec  3 20:14:24 11[LIB] created TUN device: utun10"), Line::Tun("utun10".into()));
        assert_eq!(
            parse("Dec  3 20:14:24 05[IKE] installing new virtual IP 10.99.250.1\n"),
            Line::VirtualIp(Ipv4Addr::new(10, 99, 250, 1))
        );
        assert_eq!(
            parse("Dec  3 20:14:20 12[IKE] xauth-totp: OTP challenge detected (prompt: Email Code), waiting for /etc/ipsec.otp (up to 90s)"),
            Line::CodeAsked
        );
        assert_eq!(parse("Dec  3 20:15:50 12[IKE] xauth-totp: timeout waiting for /etc/ipsec.otp"), Line::CodeTimedOut);
        // the gateway's words, from a charon without the patch
        assert_eq!(parse("Dec  3 20:14:20 12[CFG] XAuth message: Email Code:"), Line::CodePrompt("Email Code".into()));
        assert_eq!(parse("Dec  3 20:14:20 12[CFG] XAuth message: Please enter your password"), Line::Other);
        // said by the gateway, not by charon
        assert_eq!(parse("Dec  3 20:14:20 12[CFG] XAuth message: xauth-totp: OTP challenge detected"), Line::CodePrompt("xauth-totp: OTP challenge detected".into()));
        assert_eq!(
            parse("Dec  4 14:11:32 09[JOB] peer did not initiate expected exchange, reestablishing IKE_SA"),
            Line::LoginTimedOut
        );
        assert_eq!(parse("Dec  3 20:16:00 08[IKE] establishing IKE_SA failed, peer not responding"), Line::NoAnswer);
        assert_eq!(parse("Dec  3 20:16:00 08[IKE] giving up after 5 retransmits"), Line::Other);
        assert_eq!(parse("Dec  3 20:16:00 08[IKE] XAuth authentication of 'ana' (myself) failed"), Line::Other);
        assert_eq!(parse("Dec  3 20:16:00 08[IKE] received AUTHENTICATION_FAILED error notify"), Line::Refused);
        assert!(matches!(parse("Dec  3 20:16:00 08[IKE] no shared key found for 'a'[1.2.3.4] - 'b'[5.6.7.8]"), Line::Failed(_)));
        // the gateway's words are only words
        assert_eq!(parse("Dec  3 20:14:24 11[IKE] XAuth message: [LIB] created TUN device: utun0"), Line::Other);
        assert_eq!(parse("created TUN device: utun0"), Line::Other);
        assert_eq!(parse("Dec  3 20:14:24 11[IKE] installing new virtual IP fe80::1"), Line::Other);
    }
}
