//! The configuration openfortivpn reads, written whole by the service from
//! typed fields: nothing the user wrote reaches it as text.
//!
//! openfortivpn reads `key = value` lines, each value running to the end of
//! its line, trimmed. Without `-c` it would read a file in the Homebrew
//! prefix, which the user can write (and its `pppd` and `pppd-plugin` keys
//! run as root): the service always names its own.

use serde::{Deserialize, Serialize};

use crate::validate::{self, Invalid};

/// openfortivpn's limits, in bytes.
pub const MAX_USERNAME: usize = 64;
/// It reads up to 256 bytes and the line break: one more would leave the
/// line break to be read as the one-time code.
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
    /// not trust them, as openfortivpn prints them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_certs: Vec<String>,
}

fn invalid<T>(what: &'static str, reason: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid { what, reason: reason.into() })
}

/// A certificate digest: 64 hexadecimal digits, the way openfortivpn wants
/// them (lowercase). Colons, as some tools print them, are dropped.
pub fn digest(s: &str) -> Result<String, Invalid> {
    let d: String = s.trim().chars().filter(|&c| c != ':').collect::<String>().to_ascii_lowercase();
    if d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(d)
    } else {
        invalid("certificate digest", "must be the 64 hexadecimal digits of a SHA-256")
    }
}

/// A value openfortivpn would not trim or cut short. Never echoed back.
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

/// The password goes on openfortivpn's standard input, ended by a line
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

    /// The whole file. Routes, DNS and the default route stay with the
    /// service; `pppd-ipparam` only makes openfortivpn print the routes the
    /// gateway offers.
    pub fn render(&self, username_: &str) -> Result<String, Invalid> {
        self.validate()?;
        username(username_)?;
        let mut out = format!("host = {}\nport = {}\nusername = {username_}\n", self.host, self.port);
        if let Some(realm) = &self.realm {
            out.push_str(&format!("realm = {realm}\n"));
        }
        for d in &self.trusted_certs {
            out.push_str(&format!("trusted-cert = {d}\n"));
        }
        out.push_str("set-routes = 0\nset-dns = 0\npppd-use-peerdns = 0\npppd-ipparam = openfortivpn\n");
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn gateway() -> Gateway {
        Gateway { host: "vpn.example.com".into(), port: 10443, realm: None, trusted_certs: vec![CERT.into()] }
    }

    #[test]
    fn renders_only_known_keys() {
        let text = gateway().render("ana.souza").unwrap();
        assert_eq!(
            text,
            format!(
                "host = vpn.example.com\nport = 10443\nusername = ana.souza\ntrusted-cert = {CERT}\n\
                 set-routes = 0\nset-dns = 0\npppd-use-peerdns = 0\npppd-ipparam = openfortivpn\n"
            )
        );
        let with_realm = Gateway { realm: Some("staff".into()), trusted_certs: vec![], ..gateway() };
        assert!(with_realm.render("ana").unwrap().contains("\nrealm = staff\n"));
        // the password never goes in the file
        assert!(!text.contains("password"));
    }

    #[test]
    fn nothing_breaks_out_of_its_line() {
        for user in ["ana\npppd-plugin = /tmp/x.so", "", " ana", "ana ", "a\tb", &"a".repeat(65)] {
            assert!(gateway().render(user).is_err(), "{user:?}");
        }
        assert!(gateway().render("ana souza@example.com").is_ok());
        let realm = Gateway { realm: Some("x\npppd = /tmp/sh".into()), ..gateway() };
        assert!(realm.render("ana").is_err());
        for host in ["vpn.example.com\nx", "vpn example", "1.2.3", ""] {
            assert!(Gateway { host: host.into(), ..gateway() }.render("ana").is_err(), "{host:?}");
        }
        assert!(Gateway { port: 0, ..gateway() }.render("ana").is_err());
        let cert = Gateway { trusted_certs: vec![format!("{CERT}\nca-file = /tmp/ca")], ..gateway() };
        assert!(cert.render("ana").is_err());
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
