//! Where a FortiGate is and how to log in to it, and the command line
//! openconnect gets for it (`--protocol=fortinet`), made by the service from
//! typed fields: each value is one argument of its own, none of them read as
//! an option.
//!
//! The password goes on openconnect's standard input, and so does a one-time
//! code when the gateway asks for one. openconnect checks the gateway's
//! certificate against the one the service saw and accepted, by the hash of
//! its public key, and against nothing else.

use serde::{Deserialize, Serialize};

use crate::validate::{self, Invalid};

/// The limits, in bytes: those of the program that used to make these
/// tunnels, which the gateways' own are within.
pub const MAX_USERNAME: usize = 64;
/// One line of openconnect's standard input.
pub const MAX_PASSWORD: usize = 255;
pub const MAX_REALM: usize = 63;

/// Where and how to log in, from the client. Checked again by the service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gateway {
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    /// SHA-256 digests of certificates to accept even when the system does
    /// not trust them: 64 hexadecimal digits each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_certs: Vec<String>,
}

fn invalid<T>(what: &'static str, reason: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid { what, reason: reason.into() })
}

/// A certificate digest: 64 hexadecimal digits, lowercase. Colons, as some
/// tools print them, are dropped.
pub fn digest(s: &str) -> Result<String, Invalid> {
    let d: String = s.trim().chars().filter(|&c| c != ':').collect::<String>().to_ascii_lowercase();
    if d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(d)
    } else {
        invalid("certificate digest", "must be the 64 hexadecimal digits of a SHA-256")
    }
}

/// A value with nothing to trim or cut short. Never echoed back.
fn value(what: &'static str, s: &str, max: usize) -> Result<(), Invalid> {
    if s.is_empty() || s.len() > max {
        return invalid(what, format!("must have 1 to {max} bytes"));
    }
    if s.chars().any(char::is_control) {
        return invalid(what, "has control characters");
    }
    if s.starts_with(char::is_whitespace) || s.ends_with(char::is_whitespace) {
        return invalid(what, "starts or ends with a space");
    }
    Ok(())
}

pub fn username(s: &str) -> Result<(), Invalid> {
    value("username", s, MAX_USERNAME)
}

/// The password goes on openconnect's standard input, ended by a line
/// break: it can hold anything else.
pub fn password(s: &str) -> Result<(), Invalid> {
    if s.is_empty() || s.len() > MAX_PASSWORD {
        return invalid("password", format!("must have 1 to {MAX_PASSWORD} bytes"));
    }
    if s.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0)) {
        return invalid("password", "has a line break or NUL");
    }
    Ok(())
}

impl Gateway {
    pub fn validate(&self) -> Result<(), Invalid> {
        validate::host(&self.host)?;
        if self.port == 0 {
            return invalid("port", "0");
        }
        if let Some(realm) = &self.realm {
            value("realm", realm, MAX_REALM)?;
        }
        for d in &self.trusted_certs {
            if digest(d)? != *d {
                return invalid("certificate digest", "must be lowercase, without colons");
            }
        }
        Ok(())
    }

    /// `https://host:port[/realm]`: the realm is the address's path, with
    /// anything that could end the path or mean something else in it escaped.
    pub fn url(&self) -> String {
        let mut url = format!("https://{}:{}", self.host, self.port);
        if let Some(realm) = &self.realm {
            url.push('/');
            for b in realm.bytes() {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    url.push(b as char);
                } else {
                    url.push_str(&format!("%{b:02X}"));
                }
            }
        }
        url
    }

    /// openconnect's command line. It never asks on a terminal: the
    /// password is the first line of its input, a one-time code the next.
    /// `pin` is the gateway's public key as the service saw it ([`pin`]):
    /// naming it turns off every other way of trusting a certificate, the
    /// GnuTLS trust file among them, which on a Mac the user can write.
    /// Routes and DNS stay with the service: `script` is its hook.
    pub fn args(&self, username_: &str, pin_: &str, script: &str) -> Result<Vec<String>, Invalid> {
        self.validate()?;
        username(username_)?;
        pin(pin_)?;
        Ok(vec![
            "--protocol=fortinet".into(),
            "--non-inter".into(),
            "--passwd-on-stdin".into(),
            "--no-system-trust".into(),
            format!("--servercert={pin_}"),
            format!("--user={username_}"),
            format!("--script={script}"),
            self.url(),
        ])
    }
}

/// The hash of a certificate's public key, the way openconnect takes it:
/// `sha256:` and the 64 hexadecimal digits of the SHA-256 of the key (its
/// SubjectPublicKeyInfo), not of the whole certificate.
pub fn pin(s: &str) -> Result<(), Invalid> {
    match s.strip_prefix("sha256:") {
        Some(hex) if hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) => Ok(()),
        _ => invalid("public key hash", "must be sha256: and 64 lowercase hexadecimal digits"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn gateway() -> Gateway {
        Gateway { host: "vpn.example.com".into(), port: 10443, realm: None, trusted_certs: vec![CERT.into()] }
    }

    const PIN: &str = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const SCRIPT: &str = "'/usr/libexec/td' vpnc-hook 0123";

    #[test]
    fn command_line() {
        let args = gateway().args("ana.souza", PIN, SCRIPT).unwrap();
        assert_eq!(
            args,
            [
                "--protocol=fortinet",
                "--non-inter",
                "--passwd-on-stdin",
                "--no-system-trust",
                &format!("--servercert={PIN}"),
                "--user=ana.souza",
                &format!("--script={SCRIPT}"),
                "https://vpn.example.com:10443",
            ]
        );
        // the password never goes on it, nor the digests the profile trusts
        assert!(!args.iter().any(|a| a.contains("pass") && a != "--passwd-on-stdin" || a.contains(CERT)));
        let with_realm = Gateway { realm: Some("staff".into()), ..gateway() };
        let args = with_realm.args("ana", PIN, SCRIPT).unwrap();
        assert_eq!(args.last().unwrap(), "https://vpn.example.com:10443/staff");
        // a realm stays one piece of the path
        let odd = Gateway { realm: Some("a b/c?d#e%é".into()), ..gateway() };
        assert_eq!(odd.url(), "https://vpn.example.com:10443/a%20b%2Fc%3Fd%23e%25%C3%A9");
    }

    #[test]
    fn nothing_becomes_an_option_of_its_own() {
        // each stays inside the argument that names it
        let args = gateway().args("--script=/tmp/sh", PIN, SCRIPT).unwrap();
        assert_eq!(args[5], "--user=--script=/tmp/sh");
        for user in ["ana\n--script=/tmp/x", "", " ana", "ana ", "a\tb", &"a".repeat(65)] {
            assert!(gateway().args(user, PIN, SCRIPT).is_err(), "{user:?}");
        }
        assert!(gateway().args("ana souza@example.com", PIN, SCRIPT).is_ok());
        let realm = Gateway { realm: Some("x\n--script=/tmp/sh".into()), ..gateway() };
        assert!(realm.args("ana", PIN, SCRIPT).is_err());
        for host in ["vpn.example.com\nx", "vpn example", "1.2.3", "", "-vpn.example.com", "vpn.example.com/x"] {
            assert!(Gateway { host: host.into(), ..gateway() }.args("ana", PIN, SCRIPT).is_err(), "{host:?}");
        }
        assert!(Gateway { port: 0, ..gateway() }.args("ana", PIN, SCRIPT).is_err());
        let cert = Gateway { trusted_certs: vec![format!("{CERT}\n--no-check")], ..gateway() };
        assert!(cert.args("ana", PIN, SCRIPT).is_err());
        let (upper, more) = (PIN.to_uppercase(), format!("{PIN} --x"));
        for bad in ["", CERT, "pin-sha256:AAAA", "sha256:abc", &upper, &more, "--servercert"] {
            assert!(gateway().args("ana", bad, SCRIPT).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn digests_and_passwords() {
        let colons: Vec<String> = CERT.to_uppercase().as_bytes().chunks(2).map(|c| String::from_utf8_lossy(c).into()).collect();
        assert_eq!(digest(&colons.join(":")).unwrap(), CERT);
        assert!(digest("abc").is_err());
        assert!(digest(&"g".repeat(64)).is_err());
        assert!(Gateway { trusted_certs: vec![CERT.to_uppercase()], ..gateway() }.validate().is_err());

        assert!(password("p@ss word \"quoted\" #1").is_ok());
        for bad in ["", "a\nb", "a\rb", "a\0b", &"x".repeat(256)] {
            assert!(password(bad).is_err(), "{bad:?}");
        }
        assert!(password(&"x".repeat(255)).is_ok());
    }
}
