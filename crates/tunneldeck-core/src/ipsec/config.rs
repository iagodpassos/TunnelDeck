//! What the service loads into its charon, from typed fields: the
//! connection, its secrets, and charon's own configuration. Nothing the user
//! wrote reaches charon as text.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::cidr::Ipv4Cidr;
use crate::secret::Secret;
use crate::validate::{self, Invalid};
use crate::vici::Message;

/// The plugins charon loads, and nothing else: no `stroke` (it reads
/// `ipsec.secrets` and runs `_updown`), no `updown`, no `osx-attr` or
/// `resolve` (they would make the gateway's DNS the system's), no `curl`.
pub const PLUGINS: &[&str] = &[
    "nonce",
    "x509",
    "revocation",
    "constraints",
    "pubkey",
    "pkcs1",
    "pem",
    "openssl",
    "pkcs8",
    "curve25519",
    "kdf",
    "kernel-pfkey",
    "kernel-pfroute",
    "socket-default",
    "vici",
    "xauth-generic",
    "unity",
];

/// Where and how to log in, from the client. Checked again by the service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gateway {
    pub host: String,
    /// Tried when `host` does not answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_backup: Option<String>,
    /// The identity of the first round, when it is not the username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_id: Option<String>,
    /// What the gateway puts behind the tunnel (the remote traffic
    /// selectors). Routes decide what actually goes in.
    pub subnets: Vec<Ipv4Cidr>,
    /// IKE and ESP proposals, as in `ipsec.conf`: a `!` at the end keeps to
    /// them, without it charon's defaults follow.
    pub ike: String,
    pub esp: String,
}

fn invalid<T>(what: &'static str, reason: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid { what, reason: reason.into() })
}

/// An identity charon reads as a plain name: no `=` (a distinguished name),
/// no `%` (`%any`), no spaces.
pub fn identity(what: &'static str, s: &str) -> Result<(), Invalid> {
    if s.is_empty() || s.len() > 255 {
        return invalid(what, "must have 1 to 255 bytes");
    }
    if !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b'+')) {
        return invalid(what, "may only have letters, digits and . _ - @ +");
    }
    Ok(())
}

/// A password or pre-shared key: anything but a NUL.
pub fn secret(what: &'static str, s: &str) -> Result<(), Invalid> {
    if s.is_empty() || s.len() > 1024 {
        return invalid(what, "must have 1 to 1024 bytes");
    }
    if s.contains('\0') {
        return invalid(what, "has a NUL");
    }
    Ok(())
}

fn proposals(s: &str) -> Vec<String> {
    match s.strip_suffix('!') {
        Some(only) => only.split(',').map(str::to_owned).collect(),
        None => s.split(',').map(str::to_owned).chain(["default".to_owned()]).collect(),
    }
}

impl Gateway {
    pub fn validate(&self) -> Result<(), Invalid> {
        validate::host(&self.host)?;
        if let Some(backup) = &self.host_backup {
            validate::host(backup)?;
        }
        if let Some(id) = &self.local_id {
            identity("local_id", id)?;
        }
        if self.subnets.is_empty() || self.subnets.len() > 64 {
            return invalid("subnet", "must have 1 to 64 networks");
        }
        validate::proposals(&self.ike)?;
        validate::proposals(&self.esp)
    }

    /// The gateways, in the order they are tried, with the name of each
    /// connection: `<id>`, then `<id>-bkp`.
    pub fn hosts(&self, id: &str) -> Vec<(String, String)> {
        let mut out = vec![(id.to_owned(), self.host.clone())];
        if let Some(backup) = &self.host_backup {
            out.push((format!("{id}-bkp"), backup.clone()));
        }
        out
    }

    /// `load-conn` for one gateway. The CHILD_SA has the connection's name.
    /// Lifetimes and DPD are those the scripts used.
    pub fn conn(&self, name: &str, host: &str, username: &str) -> Result<Message, Invalid> {
        self.validate()?;
        identity("username", username)?;
        let id = self.local_id.as_deref().unwrap_or(username);
        let child = Message::new()
            .list("remote_ts", self.subnets.iter().map(ToString::to_string))
            .list("esp_proposals", proposals(&self.esp))
            .with("rekey_time", "42660s")
            .with("life_time", "43200s")
            .with("dpd_action", "clear")
            .with("start_action", "none");
        let conn = Message::new()
            .with("version", "1")
            .with("aggressive", "yes")
            .list("remote_addrs", [host])
            .list("vips", ["0.0.0.0"])
            .list("proposals", proposals(&self.ike))
            .with("rekey_time", "85860s")
            .with("over_time", "540s")
            .with("dpd_delay", "30s")
            .with("dpd_timeout", "120s")
            .section("local-1", Message::new().with("auth", "psk").with("id", id))
            .section("local-2", Message::new().with("auth", "xauth").with("xauth_id", username))
            .section("remote-1", Message::new().with("auth", "psk"))
            .section("children", Message::new().section(name, child));
        Ok(Message::new().section(name, conn))
    }
}

/// `load-shared` for the pre-shared key, whoever the peers.
pub fn psk(id: &str, psk: &Secret) -> Message {
    Message::new().with("id", format!("{id}-psk")).with("type", "IKE").with("data", psk.expose())
}

/// `load-shared` for the XAuth password.
pub fn xauth(id: &str, username: &str, password: &Secret) -> Message {
    Message::new()
        .with("id", format!("{id}-xauth"))
        .with("type", "XAUTH")
        .with("data", password.expose())
        .list("owners", [username])
}

/// charon's `strongswan.conf`, written by the service where only root can
/// reach, and named with `STRONGSWAN_CONF`: the one in the Homebrew prefix
/// belongs to the user. Its log goes to standard error, level 1.
/// It gives up on a silent gateway after about 47 s (three retransmissions)
/// rather than 165 s, so that the backup is tried sooner.
pub fn strongswan_conf(vici: &Path) -> Result<String, Invalid> {
    let socket = vici.to_str().filter(|s| s.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b)));
    let Some(socket) = socket else { return invalid("vici socket", format!("{}", vici.display())) };
    Ok(format!(
        "charon {{\n\
         \x20   install_routes = no\n\
         \x20   install_virtual_ip = yes\n\
         \x20   retransmit_tries = 3\n\
         \x20   load = {plugins}\n\
         \x20   filelog {{\n\
         \x20       stderr {{\n\
         \x20           default = 1\n\
         \x20           flush_line = yes\n\
         \x20           time_format = %b %e %T\n\
         \x20       }}\n\
         \x20   }}\n\
         \x20   syslog {{\n\
         \x20       daemon {{\n\
         \x20           default = -1\n\
         \x20       }}\n\
         \x20   }}\n\
         \x20   plugins {{\n\
         \x20       vici {{\n\
         \x20           socket = unix://{socket}\n\
         \x20       }}\n\
         \x20   }}\n\
         }}\n",
        plugins = PLUGINS.join(" "),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn gateway() -> Gateway {
        Gateway {
            host: "vpn.example.com".into(),
            host_backup: Some("192.0.2.10".into()),
            local_id: Some("BRANCH_ID".into()),
            subnets: vec!["10.20.0.0/16".parse().unwrap(), "0.0.0.0/0".parse().unwrap()],
            ike: "aes256-sha256-modp2048".into(),
            esp: "aes256-sha1-modp2048,aes128-sha1-modp2048!".into(),
        }
    }

    #[test]
    fn builds_the_connection() {
        let g = gateway();
        assert_eq!(
            g.hosts("acme"),
            [("acme".to_owned(), "vpn.example.com".to_owned()), ("acme-bkp".into(), "192.0.2.10".into())]
        );
        let m = g.conn("acme", "vpn.example.com", "ana.souza").unwrap();
        let c = m.section_of("acme").unwrap();
        assert_eq!((c.text("version"), c.text("aggressive")), (Some("1"), Some("yes")));
        assert_eq!(c.texts("remote_addrs"), ["vpn.example.com"]);
        assert_eq!(c.texts("vips"), ["0.0.0.0"]);
        // without a "!", charon's defaults follow
        assert_eq!(c.texts("proposals"), ["aes256-sha256-modp2048", "default"]);
        assert_eq!(c.section_of("local-1").unwrap().text("id"), Some("BRANCH_ID"));
        assert_eq!(c.section_of("local-2").unwrap().text("xauth_id"), Some("ana.souza"));
        assert_eq!(c.section_of("remote-1").unwrap().text("auth"), Some("psk"));
        let child = c.section_of("children").unwrap().section_of("acme").unwrap();
        assert_eq!(child.texts("remote_ts"), ["10.20.0.0/16", "0.0.0.0/0"]);
        assert_eq!(child.texts("esp_proposals"), ["aes256-sha1-modp2048", "aes128-sha1-modp2048"]);
        assert_eq!(child.text("start_action"), Some("none"));
        // the username is the identity when there is no other
        let plain = Gateway { local_id: None, host_backup: None, ..g };
        let m = plain.conn("acme", "vpn.example.com", "ana").unwrap();
        assert_eq!(m.section_of("acme").unwrap().section_of("local-1").unwrap().text("id"), Some("ana"));
        assert_eq!(plain.hosts("acme").len(), 1);
    }

    #[test]
    fn refuses_what_charon_would_read_otherwise() {
        let g = gateway();
        for user in ["", "%any", "CN=x, O=y", "ana souza", "a\nb", &"a".repeat(256)] {
            assert!(g.conn("acme", "vpn.example.com", user).is_err(), "{user:?}");
        }
        for bad in [
            Gateway { host: "vpn example".into(), ..gateway() },
            Gateway { host_backup: Some("x\ny".into()), ..gateway() },
            Gateway { local_id: Some("%any".into()), ..gateway() },
            Gateway { subnets: vec![], ..gateway() },
            Gateway { ike: "aes; x".into(), ..gateway() },
            Gateway { esp: "".into(), ..gateway() },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        assert!(secret("password", "p@ss \"word\" #1 ç").is_ok());
        assert!(secret("password", "a\0b").is_err());
        assert!(secret("psk", "").is_err());
    }

    #[test]
    fn secrets_and_charons_configuration() {
        let s = psk("acme", &Secret::new("k3y"));
        assert_eq!((s.text("type"), s.text("data"), s.text("id")), (Some("IKE"), Some("k3y"), Some("acme-psk")));
        assert!(s.get("owners").is_none());
        let x = xauth("acme", "ana", &Secret::new("pw"));
        assert_eq!((x.text("type"), x.texts("owners")), (Some("XAUTH"), vec!["ana"]));

        let conf = strongswan_conf(Path::new("/var/run/tunneldeck/s/acme.vici")).unwrap();
        assert!(conf.contains("socket = unix:///var/run/tunneldeck/s/acme.vici\n"));
        assert!(conf.contains("install_routes = no\n"));
        assert!(conf.contains("retransmit_tries = 3\n"));
        let load = conf.lines().find_map(|l| l.trim().strip_prefix("load = ")).unwrap();
        for absent in ["stroke", "updown", "osx-attr", "resolve", "curl"] {
            assert!(!load.split(' ').any(|p| p == absent), "{absent}");
        }
        assert!(strongswan_conf(Path::new("/tmp/a b\n}")).is_err());
    }
}
