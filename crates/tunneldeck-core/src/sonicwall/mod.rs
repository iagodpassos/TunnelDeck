//! SonicWall's SSL VPN, the protocol of NetExtender and Mobile Connect, as
//! TunnelDeck speaks it itself: there is no program to run for it.
//!
//! The gateway is logged in to over HTTPS ([`login`]), says what it offers,
//! and then carries a PPP link inside a TLS connection of its own
//! ([`frame`]), which a `pppd` on this side ends. SonicWall documents none
//! of it: this follows what the open source clients found out (nxBender and
//! its macOS port), and a firmware may differ.

pub mod frame;
pub mod login;
pub mod output;

use serde::{Deserialize, Serialize};

use crate::forti::config::digest;
use crate::validate::{self, Invalid};

pub const MAX_USERNAME: usize = 128;
pub const MAX_PASSWORD: usize = 255;
pub const MAX_DOMAIN: usize = 128;
/// The port the SSL VPN listens on unless the administrator moved it.
pub const DEFAULT_PORT: u16 = 4433;

/// Where and how to log in, from the client. Checked again by the service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gateway {
    pub host: String,
    pub port: u16,
    /// The authentication domain the administrator named, as written: the
    /// gateway tells capitals apart.
    pub domain: String,
    /// SHA-256 digests of certificates to accept even when the system does
    /// not trust them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_certs: Vec<String>,
}

fn invalid<T>(what: &'static str, reason: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid { what, reason: reason.into() })
}

/// A value sent in a form: anything a person would type on one line. Never
/// echoed back.
fn value(what: &'static str, s: &str, max: usize) -> Result<(), Invalid> {
    if s.is_empty() || s.len() > max {
        return invalid(what, format!("must have 1 to {max} bytes"));
    }
    if s.chars().any(char::is_control) {
        return invalid(what, "has control characters");
    }
    Ok(())
}

pub fn username(s: &str) -> Result<(), Invalid> {
    value("username", s, MAX_USERNAME)
}

pub fn password(s: &str) -> Result<(), Invalid> {
    value("password", s, MAX_PASSWORD)
}

pub fn domain(s: &str) -> Result<(), Invalid> {
    value("domain", s, MAX_DOMAIN)
}

impl Gateway {
    pub fn validate(&self) -> Result<(), Invalid> {
        validate::host(&self.host)?;
        if self.port == 0 {
            return invalid("port", "0");
        }
        domain(&self.domain)?;
        for d in &self.trusted_certs {
            if digest(d)? != *d {
                return invalid("certificate digest", "must be lowercase, without colons");
            }
        }
        Ok(())
    }

    /// `host:port`, for the `Host` header and the messages.
    pub fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn gateway() -> Gateway {
        Gateway { host: "vpn.example.com".into(), port: 4433, domain: "LocalDomain".into(), trusted_certs: vec![] }
    }

    #[test]
    fn checks_every_field() {
        assert!(gateway().validate().is_ok());
        assert!(Gateway { trusted_certs: vec![CERT.into()], ..gateway() }.validate().is_ok());
        for host in ["vpn.example.com\r\nHost: other", "vpn example", ""] {
            assert!(Gateway { host: host.into(), ..gateway() }.validate().is_err(), "{host:?}");
        }
        assert!(Gateway { port: 0, ..gateway() }.validate().is_err());
        for d in ["", "a\nb", &"x".repeat(129)] {
            assert!(Gateway { domain: d.into(), ..gateway() }.validate().is_err(), "{d:?}");
        }
        assert!(Gateway { domain: "Head Office".into(), ..gateway() }.validate().is_ok());
        assert!(Gateway { trusted_certs: vec![CERT.to_uppercase()], ..gateway() }.validate().is_err());
        assert_eq!(gateway().authority(), "vpn.example.com:4433");
    }

    #[test]
    fn names_and_passwords_fit_on_a_line() {
        assert!(username("ana.souza@example.com").is_ok());
        assert!(password("p@ss word & \"quoted\" = #1").is_ok());
        for bad in ["", "a\nb", "a\rb", "a\0b"] {
            assert!(username(bad).is_err(), "{bad:?}");
            assert!(password(bad).is_err(), "{bad:?}");
        }
        assert!(password(&"x".repeat(256)).is_err());
    }
}
