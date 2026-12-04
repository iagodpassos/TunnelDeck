//! Cisco Secure Access (AnyConnect) through openconnect: the gateway a SAML
//! login ended at, what the service's hook reports, and what openconnect
//! prints.
//!
//! openconnect runs its `--script` at each step of the tunnel's life, through
//! `/bin/sh -c`, with what the gateway sent in variables, and waits for it.
//! That script is the service itself (`tunneldeckd vpnc-hook <nonce>`): it
//! prints one line with the variables ([`hook`]), and the service, which
//! reads openconnect's output, sets the tunnel up from it. The nonce is the
//! session's alone and never leaves the machine, so the gateway cannot pass
//! a line of its own for one through text openconnect logs.

pub mod hook;
pub mod output;

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::cisco;
use crate::validate::Invalid;

fn invalid<T>(what: &'static str, reason: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid { what, reason: reason.into() })
}

/// Where the session goes, from the login. Checked again by the service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gateway {
    /// `https://host[:port]/usergroup`, where the login ended up.
    pub url: String,
    /// The gateway's certificate, for `--servercert` (`pin-sha256:...`).
    pub fingerprint: String,
    /// The gateway must see the same client as during the login.
    pub user_agent: String,
    pub version: String,
}

impl Gateway {
    pub fn validate(&self) -> Result<(), Invalid> {
        let url_ok = self.url.len() <= 512
            && cisco::https_host(&self.url).is_some()
            && self.url.bytes().all(|b| b.is_ascii_alphanumeric() || b"/:._-~%".contains(&b));
        if !url_ok {
            return invalid("gateway URL", format!("{:?}", self.url.chars().take(80).collect::<String>()));
        }
        let fp = &self.fingerprint;
        let fp_ok = (16..=200).contains(&fp.len())
            && !fp.starts_with('-')
            && fp.bytes().all(|b| b.is_ascii_alphanumeric() || b":+/=-_".contains(&b));
        if !fp_ok {
            return invalid("certificate hash", "unexpected characters or length");
        }
        let ua = &self.user_agent;
        if ua.is_empty() || ua.len() > 200 || ua.starts_with('-') || !ua.bytes().all(|b| (0x20..0x7f).contains(&b)) {
            return invalid("user agent", "1 to 200 printable characters");
        }
        let v = &self.version;
        if v.is_empty() || v.len() > 32 || !v.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            return invalid("version", format!("{v:?}"));
        }
        Ok(())
    }

    /// openconnect's command line: ambient trust is off (the certificate is
    /// pinned), it never asks anything, and the cookie comes on its input.
    pub fn args(&self, script: &str) -> Vec<String> {
        let mut out: Vec<String> = ["--non-inter", "--cookie-on-stdin", "--no-system-trust"].map(String::from).into();
        for (option, value) in [
            ("--servercert", self.fingerprint.as_str()),
            ("--useragent", &self.user_agent),
            ("--version-string", &self.version),
            ("--script", script),
        ] {
            out.push(option.into());
            out.push(value.into());
        }
        out.push(self.url.clone());
        out
    }
}

/// The session cookie, read by openconnect as one line.
pub fn cookie(s: &str) -> Result<(), Invalid> {
    if (1..=4096).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic()) {
        Ok(())
    } else {
        invalid("cookie", "1 to 4096 printable characters without spaces")
    }
}

/// A session's nonce: 32 hexadecimal digits.
pub fn nonce(s: &str) -> Result<(), Invalid> {
    if s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()) { Ok(()) } else { invalid("nonce", format!("{s:?}")) }
}

/// What `--script` runs: the service in hook mode, for `/bin/sh -c`.
pub fn script(exe: &Path, nonce_: &str) -> Result<String, Invalid> {
    nonce(nonce_)?;
    let exe = exe.to_str().filter(|p| p.starts_with('/') && !p.contains(['\'', '\n', '\0']));
    match exe {
        Some(exe) => Ok(format!("'{exe}' vpnc-hook {nonce_}")),
        None => invalid("service path", "not absolute, or not something /bin/sh can take quoted"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn gateway() -> Gateway {
        Gateway {
            url: "https://vpn.example.com/CORP_VPN".into(),
            fingerprint: "pin-sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=".into(),
            user_agent: "AnyConnect Darwin_i386 4.7.00136".into(),
            version: "4.7.00136".into(),
        }
    }

    #[test]
    fn checks_the_gateway() {
        gateway().validate().unwrap();
        for url in ["http://vpn.example.com/X", "https://vpn.example.com/X Y", "https://-x/X", "https://vpn.example.com/a\"b"] {
            assert!(Gateway { url: url.into(), ..gateway() }.validate().is_err(), "{url}");
        }
        assert!(Gateway { fingerprint: "--script=x".into(), ..gateway() }.validate().is_err());
        assert!(Gateway { user_agent: "a\nb".into(), ..gateway() }.validate().is_err());
        assert!(Gateway { version: "4.7 ; x".into(), ..gateway() }.validate().is_err());
    }

    #[test]
    fn command_line() {
        let args = gateway().args("'/usr/libexec/td' vpnc-hook 0123");
        assert_eq!(&args[..3], ["--non-inter", "--cookie-on-stdin", "--no-system-trust"]);
        assert_eq!(args.last().unwrap(), "https://vpn.example.com/CORP_VPN");
        let at = args.iter().position(|a| a == "--script").unwrap();
        assert_eq!(args[at + 1], "'/usr/libexec/td' vpnc-hook 0123");
    }

    #[test]
    fn cookies_nonces_and_the_script() {
        assert!(cookie("A1B2@3@C4D5E6").is_ok());
        for bad in ["", "a b", "a\nb", &"x".repeat(4097)] {
            assert!(cookie(bad).is_err(), "{bad:?}");
        }
        let n = "0123456789abcdef0123456789ABCDEF";
        assert_eq!(script(Path::new("/opt/td/tunneldeckd"), n).unwrap(), format!("'/opt/td/tunneldeckd' vpnc-hook {n}"));
        assert!(script(Path::new("/opt/it's/td"), n).is_err());
        assert!(script(Path::new("td"), n).is_err());
        assert!(script(Path::new("/opt/td"), "short").is_err());
    }
}
